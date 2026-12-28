"""The report API and the files of the Outlook add-in, in one small Flask app.

    POST /api/report                 a report from the button (see below)
    GET  /addin/manifest.xml         the add-in manifest an admin uploads
    GET  /addin/commands.html        page that loads the handler (web, new Outlook, Mac)
    GET  /addin/spamreporting.js     the handler, with MSAL.js bundled in
    GET  /addin/icon-<size>.png
    GET  /.well-known/microsoft-officeaddins-allowed.json   (classic Outlook)

A report is accepted only if, in this order:
1. it carries a valid Entra ID token for our tenant and API (token.py);
2. the reporter is in ALLOWED_SENDERS and is not the checker's own address;
3. the body is JSON {"eml": "<base64>"} and the email fits the size limit;
4. the reporter and the whole service are under their hourly limits.
Then it is queued and the answer is 202. The analysis and the Hebrew reply
by email happen in the mail service, so a slow analysis never keeps the
Outlook button waiting, and the same gate, analysis and storage apply as
for a forwarded email.

The API never opens, parses or follows anything in the reported email.
"""

from __future__ import annotations

import base64
import binascii
import logging
from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from pathlib import Path

from flask import Flask, Response, jsonify, render_template, request

from emailcheck.parser import MAX_EMAIL_BYTES
from emailcheck.report.queue import ReportQueue
from emailcheck.report.settings import ReportSettings
from emailcheck.report.token import EntraTokenVerifier, InvalidToken
from emailcheck.service.gate import is_allowed

log = logging.getLogger("emailcheck.report")

ADDIN_DIR = Path(__file__).parent / "addin"
ICON_SIZES = (16, 32, 64, 80, 128)
# The address Microsoft's current Outlook samples load Office.js from.
OFFICE_JS = "https://officeapis.public.onecdn.static.microsoft/1/office.js"
# Base64 makes the email a third larger; a little room for the JSON around it.
MAX_BODY_BYTES = MAX_EMAIL_BYTES * 4 // 3 + 64 * 1024

API_HEADERS = {
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
}

# Shown by Outlook after the button is used. Plain text; Outlook renders it.
TEXTS = {
    "title": "דיווח על הודעה חשודה",
    "ok": "ההודעה נשלחה לבדיקה והועברה לתיקיית דואר הזבל. התשובה תגיע אליכם במייל בדקות הקרובות.",
    "401": "לא הצלחנו לאמת את החשבון שלכם.",
    "403": "הכתובת שלכם לא רשומה בשירות הבדיקה. פנו לצוות אבטחת המידע.",
    "413": "ההודעה גדולה מדי לדיווח בכפתור.",
    "429": "נשלחו יותר מדי דיווחים בשעה האחרונה. נסו שוב מאוחר יותר.",
    "failed": "הדיווח לא נשלח.",
    "unsupported": "הגרסה הזאת של Outlook לא תומכת בכפתור הדיווח.",
}


def _fallback(settings: ReportSettings) -> str:
    if settings.reply_from:
        return f" אפשר להעביר את ההודעה כקובץ מצורף לכתובת {settings.reply_from}."
    return " אפשר להעביר את ההודעה כקובץ מצורף לשירות הבדיקה."


def addin_texts(settings: ReportSettings) -> dict[str, str]:
    texts = dict(TEXTS)
    for key in ("401", "413", "failed", "unsupported"):
        texts[key] += _fallback(settings)
    return texts


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def create_report_app(
    settings: ReportSettings,
    *,
    verifier: EntraTokenVerifier | None = None,
    queue: ReportQueue | None = None,
    now: Callable[[], datetime] = _utc_now,
) -> Flask:
    app = Flask(__name__, template_folder=str(ADDIN_DIR), static_folder=None)
    app.config["MAX_CONTENT_LENGTH"] = MAX_BODY_BYTES
    verifier = verifier or EntraTokenVerifier(
        tenant_id=settings.tenant_id, client_id=settings.client_id, scope=settings.scope
    )
    if queue is None:
        Path(settings.queue_path).parent.mkdir(parents=True, exist_ok=True)
        queue = ReportQueue(settings.queue_path)
    base = settings.public_url

    # Rendered once at start-up: the values come from settings, never from requests.
    with app.app_context():
        handler_js = render_template(
            "handler.js",
            config={
                "clientId": settings.client_id,
                "authority": f"https://login.microsoftonline.com/{settings.tenant_id}",
                "scope": settings.full_scope,
                "endpoint": f"{base}/api/report",
                "texts": addin_texts(settings),
            },
        )
        manifest = render_template("manifest.xml", s=settings, base=base, addin_id=settings.addin_id)
        commands = render_template("commands.html", office_js=OFFICE_JS)
    msal_js = (ADDIN_DIR / "vendor" / "msal-browser.min.js").read_text(encoding="utf-8")
    # Classic Outlook on Windows loads only this one file, so MSAL goes in it.
    bundle = msal_js + "\n;\n" + handler_js
    icons = {size: (ADDIN_DIR / f"icon-{size}.png").read_bytes() for size in ICON_SIZES}

    def api_response(status: int, code: str) -> Response:
        response = jsonify({"status": code})
        response.status_code = status
        for name, value in API_HEADERS.items():
            response.headers[name] = value
        response.headers["Access-Control-Allow-Origin"] = base
        response.headers["Vary"] = "Origin"
        if status == 401:
            response.headers["WWW-Authenticate"] = 'Bearer error="invalid_token"'
        if status == 429:
            response.headers["Retry-After"] = "3600"
        return response

    def static(body: str | bytes, mimetype: str) -> Response:
        response = Response(body, mimetype=mimetype)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Cache-Control"] = "no-cache"
        return response

    @app.errorhandler(413)
    def too_large(_error):
        log.info("report refused: request too large")
        return api_response(413, "too_large")

    @app.route("/api/report", methods=["OPTIONS"])
    def preflight():
        response = Response(status=204)
        response.headers["Access-Control-Allow-Origin"] = base
        response.headers["Access-Control-Allow-Methods"] = "POST"
        response.headers["Access-Control-Allow-Headers"] = "Authorization, Content-Type"
        response.headers["Access-Control-Max-Age"] = "600"
        response.headers["Vary"] = "Origin"
        return response

    @app.post("/api/report")
    def report():
        scheme, _, token = request.headers.get("Authorization", "").partition(" ")
        if scheme.lower() != "bearer" or not token.strip():
            log.info("report refused: no bearer token")
            return api_response(401, "unauthorized")
        try:
            reporter = verifier.verify(token.strip())
        except InvalidToken as exc:
            log.info("report refused: %s", exc)
            return api_response(401, "unauthorized")

        address = reporter.address
        if address == settings.reply_from or not is_allowed(address, settings.allowed_senders):
            log.info("report refused: %s is not an allowed sender", address)
            return api_response(403, "not_allowed")

        body = request.get_json(silent=True)
        encoded = body.get("eml") if isinstance(body, dict) else None
        if not isinstance(encoded, str) or not encoded:
            return api_response(400, "bad_request")
        if len(encoded) > MAX_BODY_BYTES:
            return api_response(413, "too_large")
        try:
            raw = base64.b64decode(encoded, validate=True)
        except (binascii.Error, ValueError):
            return api_response(400, "bad_request")
        if not raw:
            return api_response(400, "bad_request")
        if len(raw) > MAX_EMAIL_BYTES:
            log.info("report refused: email from %s is too large", address)
            return api_response(413, "too_large")

        moment = now()
        hour_ago = moment - timedelta(hours=1)
        if queue.count_since(hour_ago, address) >= settings.rate_limit_per_sender_per_hour:
            log.info("report refused: %s is over the hourly limit", address)
            return api_response(429, "rate_limited")
        if queue.count_since(hour_ago) >= settings.rate_limit_total_per_hour:
            log.info("report refused: service is over the hourly limit")
            return api_response(429, "rate_limited")

        report_id = queue.add(address, raw, moment)
        log.info("report %s queued from %s (%d bytes)", report_id, address, len(raw))
        return api_response(202, "queued")

    @app.get("/addin/manifest.xml")
    def manifest_xml():
        response = static(manifest, "application/xml")
        response.headers["Content-Disposition"] = 'attachment; filename="manifest.xml"'
        return response

    @app.get("/addin/commands.html")
    def commands_html():
        return static(commands, "text/html")

    @app.get("/addin/spamreporting.js")
    def handler():
        return static(bundle, "application/javascript")

    @app.get("/addin/icon-<int:size>.png")
    def icon(size: int):
        if size not in icons:
            return Response(status=404)
        return static(icons[size], "image/png")

    @app.get("/.well-known/microsoft-officeaddins-allowed.json")
    def well_known():
        # Classic Outlook on Windows runs the handler file directly, not in
        # a page; this file tells it that file may use SSO and CORS.
        return static(
            app.json.dumps({"allowed": [f"{base}/addin/spamreporting.js"]}), "application/json"
        )

    return app


def create_report_app_from_env() -> Flask:
    """Entry point for gunicorn: emailcheck.report.app:create_report_app_from_env()."""
    import os

    from emailcheck.service.config import load_env_file

    load_env_file(os.environ.get("ENV_FILE", ".env"))
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    return create_report_app(ReportSettings.from_env())
