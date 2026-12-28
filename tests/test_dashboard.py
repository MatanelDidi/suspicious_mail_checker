"""The manager dashboard: login, access control, escaping, headers, data.

Every request goes through Flask's test client (no socket), and the
sandbox fixture fails the test on any network access. Scrypt uses small
parameters here so the suite stays fast; production uses the defaults.
"""

from __future__ import annotations

import re
import sqlite3
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from email.utils import make_msgid
from pathlib import Path

import pytest

from emailcheck.dashboard.app import SECURITY_HEADERS, SESSION_COOKIE, create_app
from emailcheck.dashboard.auth import (
    MAX_FAILURES_PER_USER,
    AuthStore,
    ScryptParams,
    hash_password,
    verify_password,
)
from emailcheck.dashboard.data import ResultsReader
from emailcheck.dashboard.demo import XSS_SUBJECT, load_demo
from emailcheck.pipeline import Sources
from emailcheck.service.mail import IncomingMessage
from emailcheck.service.runner import process_message
from emailcheck.service.store import Store

from test_service import FakeSender, make_config, submission

NOW = datetime(2026, 12, 28, 10, 0, tzinfo=timezone.utc)
FAST = ScryptParams(n=2**10, r=8, p=1)
PASSWORD = "correct horse battery"
TEMPLATES = Path(__file__).parent.parent / "src" / "emailcheck" / "dashboard" / "templates"
BASE = "https://localhost"  # cookies are Secure


def xss_submission() -> bytes:
    """An employee forwarding an email whose subject, sender and body attack the browser."""
    inner = EmailMessage()
    inner["From"] = '"<img src=x onerror=alert(1)>" <it@evil-login.example>'
    inner["To"] = "yossi@fabrikam.example"
    inner["Subject"] = XSS_SUBJECT
    inner["Message-ID"] = make_msgid(domain="evil-login.example")
    inner.set_content("Verify your password: http://evil-login.example/v <script>alert(2)</script>")
    inner.add_alternative("<script>alert(3)</script><a href='javascript:alert(4)'>x</a>", subtype="html")
    outer = EmailMessage()
    outer["From"] = "yossi@fabrikam.example"
    outer["To"] = "checker@fabrikam.example"
    outer["Subject"] = "Fwd"
    outer["Message-ID"] = make_msgid(domain="fabrikam.example")
    outer["Authentication-Results"] = "mx.fabrikam.example; dmarc=pass header.from=fabrikam.example"
    outer.set_content("look")
    outer.add_attachment(inner)
    return outer.as_bytes()


@pytest.fixture
def results_db(tmp_path) -> Path:
    path = tmp_path / "results.sqlite3"
    store = Store(path)
    config = make_config()
    for i, raw in enumerate([submission(), xss_submission(), submission(fixture="plain.eml")]):
        process_message(
            IncomingMessage(str(i), raw, len(raw)), config=config, store=store,
            sender=FakeSender(), sources=Sources(), now=NOW - timedelta(days=i * 8),
        )
    store.record_rejected(NOW, "sender_not_allowed", "x@evil.example", None)
    store.close()
    return path


@pytest.fixture
def app(results_db, tmp_path, sandbox):
    app = create_app(results_db, tmp_path / "auth.sqlite3", scrypt_params=FAST, now=lambda: NOW)
    AuthStore(tmp_path / "auth.sqlite3", FAST).set_user("manager", PASSWORD, NOW)
    return app


@pytest.fixture
def client(app):
    return app.test_client()


def login_csrf(client) -> str:
    page = client.get("/login", base_url=BASE).get_data(as_text=True)
    return re.search(r'name="csrf_token" value="([^"]+)"', page).group(1)


def login(client, password=PASSWORD, username="manager"):
    token = login_csrf(client)
    return client.post(
        "/login", base_url=BASE,
        data={"username": username, "password": password, "csrf_token": token},
    )


def session_csrf(client) -> str:
    page = client.get("/", base_url=BASE).get_data(as_text=True)
    return re.search(r'name="csrf_token" value="([^"]+)"', page).group(1)


# --- access control ---------------------------------------------------------


@pytest.mark.parametrize("path", ["/", "/emails", "/emails/1", "/emails/999"])
def test_every_page_requires_login(client, path):
    response = client.get(path, base_url=BASE)
    assert response.status_code == 302
    assert response.headers["Location"].endswith("/login")


def test_logout_without_login_is_refused(client):
    response = client.post("/logout", base_url=BASE)
    assert response.status_code == 302 and response.headers["Location"].endswith("/login")


def test_forged_session_cookie_is_refused(client):
    client.set_cookie(SESSION_COOKIE, "not-a-real-token", domain="localhost")
    assert client.get("/", base_url=BASE).status_code == 302


def test_login_and_pages(client):
    response = login(client)
    assert response.status_code == 302 and response.headers["Location"].endswith("/")
    for path in ("/", "/emails", "/emails/1"):
        assert client.get(path, base_url=BASE).status_code == 200


def test_session_cookie_flags(client):
    response = login(client)
    cookie = next(h for h in response.headers.getlist("Set-Cookie") if h.startswith(SESSION_COOKIE))
    lowered = cookie.lower()
    assert "httponly" in lowered and "secure" in lowered and "samesite=strict" in lowered
    assert "path=/" in lowered and "domain=" not in lowered  # required by __Host-


@pytest.mark.parametrize(
    "username, password", [("manager", "wrong password!!"), ("nobody", PASSWORD)]
)
def test_wrong_credentials_get_the_same_answer(client, username, password):
    response = login(client, password=password, username=username)
    assert response.status_code == 401
    assert "שם המשתמש או הסיסמה שגויים" in response.get_data(as_text=True)
    assert not any(h.startswith(SESSION_COOKIE) for h in response.headers.getlist("Set-Cookie"))


def test_login_without_csrf_token_is_refused(client):
    login_csrf(client)
    response = client.post(
        "/login", base_url=BASE, data={"username": "manager", "password": PASSWORD, "csrf_token": "x"}
    )
    assert response.status_code == 400


def test_logout_needs_csrf_and_ends_the_session(client):
    login(client)
    assert client.post("/logout", base_url=BASE, data={"csrf_token": "forged"}).status_code == 400
    assert client.get("/", base_url=BASE).status_code == 200  # still logged in
    client.post("/logout", base_url=BASE, data={"csrf_token": session_csrf(client)})
    assert client.get("/", base_url=BASE).status_code == 302


def test_login_rate_limit(client):
    for _ in range(MAX_FAILURES_PER_USER):
        assert login(client, password="wrong password!!").status_code == 401
    # Even the right password is refused while the limit holds.
    response = login(client)
    assert response.status_code == 429
    assert "יותר מדי ניסיונות" in response.get_data(as_text=True)


def test_rate_limit_expires(tmp_path, sandbox):
    store = AuthStore(tmp_path / "a.sqlite3", FAST)
    store.set_user("manager", PASSWORD, NOW)
    for _ in range(MAX_FAILURES_PER_USER):
        store.login("manager", "nope", "1.2.3.4", NOW)
    later = NOW + timedelta(minutes=16)
    assert store.login("manager", PASSWORD, "1.2.3.4", later)


def test_session_expires(tmp_path, sandbox):
    store = AuthStore(tmp_path / "a.sqlite3", FAST)
    store.set_user("manager", PASSWORD, NOW)
    token = store.login("manager", PASSWORD, "c", NOW)
    assert store.session(token, NOW + timedelta(hours=7))
    assert store.session(token, NOW + timedelta(hours=9)) is None


def test_password_change_ends_sessions(tmp_path, sandbox):
    store = AuthStore(tmp_path / "a.sqlite3", FAST)
    store.set_user("manager", PASSWORD, NOW)
    token = store.login("manager", PASSWORD, "c", NOW)
    store.set_user("manager", "another long password", NOW)
    assert store.session(token, NOW) is None


# --- passwords and stored secrets ---------------------------------------------


def test_password_hashing():
    stored = hash_password(PASSWORD, FAST)
    assert stored.startswith("scrypt$") and PASSWORD not in stored
    assert verify_password(PASSWORD, stored)
    assert not verify_password(PASSWORD + "x", stored)
    assert hash_password(PASSWORD, FAST) != stored  # random salt
    assert not verify_password(PASSWORD, "garbage")


def test_short_passwords_are_refused(tmp_path, sandbox):
    with pytest.raises(ValueError):
        AuthStore(tmp_path / "a.sqlite3", FAST).set_user("manager", "short", NOW)


def test_database_keeps_no_password_or_session_token(tmp_path, sandbox):
    path = tmp_path / "a.sqlite3"
    store = AuthStore(path, FAST)
    store.set_user("manager", PASSWORD, NOW)
    token = store.login("manager", PASSWORD, "c", NOW)
    dump = "\n".join(sqlite3.connect(path).iterdump())
    assert PASSWORD not in dump and token not in dump


# --- hostile content ---------------------------------------------------------


def _xss_id(results_db) -> int:
    rows = sqlite3.connect(results_db).execute("SELECT id, subject FROM submissions").fetchall()
    return next(i for i, subject in rows if subject and "<script>" in subject)


@pytest.mark.parametrize("page", ["list", "detail"])
def test_script_in_email_is_shown_as_harmless_text(client, results_db, page):
    login(client)
    path = "/emails" if page == "list" else f"/emails/{_xss_id(results_db)}"
    html = client.get(path, base_url=BASE).get_data(as_text=True)

    # The attack is visible as text...
    assert "&lt;script&gt;" in html
    # ...but no tag or handler from the email reaches the page.
    assert "<script" not in html.lower()
    assert "<img" not in html.lower()
    assert re.search(r"<[^>]+\son\w+\s*=", html, re.IGNORECASE) is None  # no event handlers
    # "javascript:" may appear as text in an explanation, never in an attribute.
    assert re.search(r"(href|src|action)\s*=\s*[\"']?\s*javascript:", html, re.IGNORECASE) is None
    # Links from the email are never anchors; in text they are defanged.
    assert re.search(r'href="[^"]*evil', html) is None
    assert "http://evil-login" not in html


def test_no_template_disables_escaping():
    for template in TEMPLATES.glob("*.html"):
        text = template.read_text(encoding="utf-8")
        assert "|safe" not in text.replace(" ", ""), template.name
        assert "autoescape false" not in text, template.name
        assert "Markup" not in text, template.name


def test_security_headers_on_every_response(client):
    login(client)
    for path in ("/login", "/", "/emails", "/emails/1", "/static/style.css", "/emails/999"):
        response = client.get(path, base_url=BASE)
        for name, value in SECURITY_HEADERS.items():
            assert response.headers.get(name) == value, (path, name)
    csp = SECURITY_HEADERS["Content-Security-Policy"]
    assert "script-src" not in csp and "default-src 'none'" in csp  # no script at all


def test_pages_have_no_script_at_all(client):
    login(client)
    for path in ("/login", "/", "/emails", "/emails/1"):
        assert "<script" not in client.get(path, base_url=BASE).get_data(as_text=True).lower()


# --- data ---------------------------------------------------------------------


def test_overview_counts(client):
    login(client)
    html = client.get("/", base_url=BASE).get_data(as_text=True)
    assert "מיילים נבדקו" in html
    assert re.search(r'<span class="num">3</span><span>מיילים נבדקו', html)
    assert re.search(r'<span class="num">1</span><span>נדחו', html)


def test_list_filters(client):
    login(client)
    html = client.get("/emails?verdict=no_suspicious_signs", base_url=BASE).get_data(as_text=True)
    assert html.count('class="badge v-no_suspicious_signs"') == 1
    assert 'class="badge v-malicious"' not in html
    html = client.get(f"/emails?from={(NOW - timedelta(days=3)).date()}", base_url=BASE).get_data(as_text=True)
    assert html.count("פרטים") == 1
    # Junk filter values are ignored, not errors.
    assert client.get("/emails?verdict=<x>&from=nope&page=-4", base_url=BASE).status_code == 200


def test_detail_shows_signals_and_reply(client):
    login(client)
    html = client.get("/emails/1", base_url=BASE).get_data(as_text=True)
    assert "ההודעה זדונית" in html
    assert "סימנים שנמצאו" in html and "content_secrecy" in html
    assert "התשובה שנשלחה לעובד" in html and "מה לעשות עכשיו" in html


def test_purged_rows_say_so(client, results_db):
    store = Store(results_db)
    store.purge_content(NOW + timedelta(days=60), 30)
    store.close()
    login(client)
    assert "נמחק לפי מדיניות השמירה" in client.get("/emails", base_url=BASE).get_data(as_text=True)
    html = client.get("/emails/1", base_url=BASE).get_data(as_text=True)
    assert "נמחקה לפי מדיניות השמירה" in html
    assert "content_secrecy" in html  # signal names are kept


def test_results_database_is_opened_read_only(results_db, sandbox):
    reader = ResultsReader(results_db)
    with pytest.raises(sqlite3.OperationalError):
        reader._db.execute("DELETE FROM submissions")


def test_addresses_lose_hidden_characters():
    from emailcheck.dashboard.data import display_address

    assert display_address("ceo\u202e@\u200bcorp.example\x07") == "ceo@corp.example"
    assert display_address("a" * 300, limit=10) == "a" * 9 + "…"


def test_missing_results_database(tmp_path):
    with pytest.raises(FileNotFoundError):
        ResultsReader(tmp_path / "missing.sqlite3")


# --- store migration and demo ---------------------------------------------------


def test_old_database_gets_new_columns(tmp_path, sandbox):
    path = tmp_path / "old.sqlite3"
    db = sqlite3.connect(path)
    db.executescript(
        "CREATE TABLE submissions (id INTEGER PRIMARY KEY, received_at TEXT NOT NULL, "
        "status TEXT NOT NULL, reason TEXT NOT NULL, forwarder TEXT, message_id TEXT, "
        "forward_type TEXT, verdict TEXT, rules TEXT, signals TEXT, details TEXT, raw BLOB, "
        "content_purged_at TEXT);"
    )
    details = '{"verdict": {"caveats": [{"id": "headers_not_checked", "text": "x"}]}, "original": {"subject": "Hi", "from": {"address": "a@b.example"}}}'
    db.execute(
        "INSERT INTO submissions (received_at, status, reason, details) VALUES (?, 'replied', 'accepted', ?)",
        (NOW.isoformat(), details),
    )
    db.commit()
    db.close()
    store = Store(path)
    row = store.row(1)
    assert (row["subject"], row["claimed_sender"], row["partial"]) == ("Hi", "a@b.example", 1)


def test_demo_data_matches_test_verdicts(tmp_path, sandbox):
    store = Store(tmp_path / "demo.sqlite3")
    fixtures = Path(__file__).parent / "fixtures"
    outcomes = dict(line.split(": ") for line in load_demo(fixtures, store, NOW)[:14])
    assert outcomes["forward_attachment.eml"] == "replied:malicious"
    assert outcomes["no_auth.eml"] == "replied:suspicious"
    assert outcomes["plain.eml"] == "replied:no_suspicious_signs"
    assert outcomes["xss-demo"] == "replied:malicious"
