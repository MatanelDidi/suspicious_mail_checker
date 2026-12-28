"""The dashboard web app (Flask, server-rendered, no JavaScript).

Everything shown comes from hostile emails, so there are three layers:
1. Jinja2 escapes every value (autoescape); no template uses |safe, and a
   test fails if one does.
2. Hostile text is also passed through display_text(): direction-control
   characters removed, links defanged (hxxp://evil[.]example) and never
   wrapped in <a>.
3. A Content-Security-Policy that allows no script at all, so even an
   escaping mistake could not run code in the manager's browser.

Every page needs a login; the session cookie is HttpOnly, Secure,
SameSite=Strict and __Host- prefixed. POST forms carry a CSRF token.
"""

from __future__ import annotations

import hmac
import os
import secrets
from datetime import date, datetime, timezone
from pathlib import Path

from flask import Flask, abort, g, redirect, render_template, request, url_for

from emailcheck.dashboard.auth import AuthStore, RateLimited, ScryptParams, DEFAULT_PARAMS
from emailcheck.dashboard.data import LEVELS, ResultsReader, display_address, display_text
from emailcheck.service import hebrew

SESSION_COOKIE = "__Host-session"
LOGIN_CSRF_COOKIE = "__Host-login-csrf"

SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; "
        "frame-ancestors 'none'; base-uri 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
    "Cross-Origin-Opener-Policy": "same-origin",
}

VERDICT_LABELS = {**hebrew.HEADLINES, "failed": "הבדיקה לא הושלמה"}
SEVERITY_LABELS = {"high": "חמור", "medium": "בינוני", "low": "נמוך", "info": "מידע"}
ANALYZER_LABELS = {
    "headers": "שולח ואימות",
    "links": "קישורים",
    "attachments": "קבצים מצורפים",
    "content": "תוכן",
}
FORWARD_LABELS = {
    "attachment": "הועבר כקובץ מצורף (כותרות מלאות)",
    "inline": "הועבר כטקסט (בלי הכותרות המקוריות)",
    "none": "נשלח ישירות",
    "report_button": "דווח בכפתור ב-Outlook (כותרות מלאות)",
}


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _parse_date(value: str | None) -> date | None:
    try:
        return date.fromisoformat(value) if value else None
    except ValueError:
        return None


def create_app(
    results_path: str | Path,
    auth_path: str | Path,
    *,
    scrypt_params: ScryptParams = DEFAULT_PARAMS,
    now=_utc_now,
) -> Flask:
    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = 16 * 1024  # only small forms are posted
    auth = AuthStore(auth_path, scrypt_params)
    results_path = Path(results_path)
    reader: list[ResultsReader] = []  # opened on first use: the service creates the file

    def results() -> ResultsReader:
        if not reader:
            reader.append(ResultsReader(results_path))
        return reader[0]

    app.jinja_env.globals.update(
        verdict_label=lambda v: VERDICT_LABELS.get(v or "failed", v),
        severity_label=lambda s: SEVERITY_LABELS.get(s, s),
        analyzer_label=lambda a: ANALYZER_LABELS.get(a, a),
        forward_label=lambda f: FORWARD_LABELS.get(f or "", f or ""),
        rule_text=lambda r: hebrew.RULES.get(r, r),
        caveat_text=lambda c: hebrew.CAVEATS.get(c, c),
        signal_text=hebrew.signal_text,
        clean=display_text,
        address=display_address,
        levels=LEVELS,
    )

    def client_address() -> str:
        return request.remote_addr or "unknown"

    def set_cookie(response, name: str, value: str, max_age: int | None) -> None:
        response.set_cookie(
            name, value, max_age=max_age, path="/", secure=True, httponly=True, samesite="Strict"
        )

    @app.before_request
    def require_login():
        g.session = auth.session(request.cookies.get(SESSION_COOKIE, ""), now())
        if request.endpoint in {"login", "static"}:
            return None
        if g.session is None:
            return redirect(url_for("login"))
        if request.method == "POST":
            sent = request.form.get("csrf_token", "")
            if not hmac.compare_digest(sent, g.session.csrf_token):
                abort(400)
        return None

    @app.after_request
    def security_headers(response):
        for name, value in SECURITY_HEADERS.items():
            response.headers[name] = value
        return response

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if g.session is not None:
            return redirect(url_for("overview"))
        error = None
        status = 200
        if request.method == "POST":
            cookie_token = request.cookies.get(LOGIN_CSRF_COOKIE, "")
            form_token = request.form.get("csrf_token", "")
            if not cookie_token or not hmac.compare_digest(cookie_token, form_token):
                abort(400)
            try:
                token = auth.login(
                    request.form.get("username", ""),
                    request.form.get("password", ""),
                    client_address(),
                    now(),
                )
            except RateLimited:
                error, status = "יותר מדי ניסיונות כניסה. נסו שוב בעוד כרבע שעה.", 429
            else:
                if token:
                    response = redirect(url_for("overview"))
                    set_cookie(response, SESSION_COOKIE, token, max_age=None)
                    response.delete_cookie(LOGIN_CSRF_COOKIE, path="/", secure=True, samesite="Strict")
                    return response
                error, status = "שם המשתמש או הסיסמה שגויים.", 401

        csrf = secrets.token_urlsafe(32)
        response = app.make_response(
            (render_template("login.html", csrf_token=csrf, error=error), status)
        )
        set_cookie(response, LOGIN_CSRF_COOKIE, csrf, max_age=3600)
        return response

    @app.post("/logout")
    def logout():
        auth.logout(request.cookies.get(SESSION_COOKIE, ""))
        response = redirect(url_for("login"))
        response.delete_cookie(SESSION_COOKIE, path="/", secure=True, samesite="Strict")
        return response

    @app.get("/")
    def overview():
        data = results().overview(now())
        peak = max((w.total for w in data.weeks), default=0) or 1
        return render_template("overview.html", data=data, peak=peak)

    @app.get("/emails")
    def emails():
        verdict = request.args.get("verdict") or None
        if verdict not in (*LEVELS, "failed", None):
            verdict = None
        date_from = _parse_date(request.args.get("from"))
        date_to = _parse_date(request.args.get("to"))
        try:
            page = max(int(request.args.get("page", "1")), 1)
        except ValueError:
            page = 1
        rows, has_next = results().emails(
            verdict=verdict, date_from=date_from, date_to=date_to, page=page
        )
        filters = {
            "verdict": verdict or "",
            "from": date_from.isoformat() if date_from else "",
            "to": date_to.isoformat() if date_to else "",
        }
        return render_template(
            "emails.html", rows=rows, page=page, has_next=has_next, filters=filters
        )

    @app.get("/emails/<int:email_id>")
    def email(email_id: int):
        detail = results().email(email_id)
        if detail is None:
            abort(404)
        return render_template("email.html", detail=detail)

    @app.context_processor
    def current_user():
        return {"session": g.get("session")}

    return app


def create_app_from_env() -> Flask:
    """Entry point for gunicorn: emailcheck.dashboard.app:create_app_from_env()."""
    app = create_app(
        os.environ.get("DATABASE_PATH") or "data/results.sqlite3",
        os.environ.get("DASHBOARD_AUTH_PATH") or "data/dashboard.sqlite3",
    )
    if os.environ.get("DASHBOARD_BEHIND_PROXY", "").strip().lower() in {"1", "true", "yes"}:
        # Behind exactly one reverse proxy: take the client address from its
        # X-Forwarded-For, so the login limit counts real clients. Do not
        # turn this on without a proxy: clients could then forge the header.
        from werkzeug.middleware.proxy_fix import ProxyFix

        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)
    return app
