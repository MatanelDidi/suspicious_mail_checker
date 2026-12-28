"""The report API and the add-in files it serves. Offline: no token is sent
to Microsoft, keys are generated here, the queue is in memory, and the
sandbox fixture fails any test that opens a socket.
"""

from __future__ import annotations

import base64
import json
import re
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

import emailcheck.report.app as report_app
from conftest import load_fixture
from emailcheck.pipeline import ConfigError
from emailcheck.report.app import OFFICE_JS, create_report_app
from emailcheck.report.queue import ReportQueue
from emailcheck.report.settings import ReportSettings
from emailcheck.report.token import EntraTokenVerifier, InvalidToken, Reporter, issuer

NOW = datetime(2026, 12, 28, 10, 0, tzinfo=timezone.utc)
BASE = "https://report.fabrikam.example"
TENANT = "11111111-2222-3333-4444-555555555555"
CLIENT = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
EML = load_fixture("ceo_fraud_he.eml")
OFFICE_NS = "{http://schemas.microsoft.com/office/appforoffice/1.1}"


def make_settings(**overrides) -> ReportSettings:
    values = dict(
        public_url=BASE,
        tenant_id=TENANT,
        client_id=CLIENT,
        scope="Report.Submit",
        queue_path=":memory:",
        allowed_senders=frozenset({"@fabrikam.example"}),
        rate_limit_per_sender_per_hour=3,
        rate_limit_total_per_hour=5,
        reply_from="checker@fabrikam.example",
    )
    values.update(overrides)
    return ReportSettings(**values)


class FakeVerifier:
    """Tokens are "good:<address>"; anything else is refused."""

    def __init__(self) -> None:
        self.seen: list[str] = []

    def verify(self, token: str) -> Reporter:
        self.seen.append(token)
        if not token.startswith("good:"):
            raise InvalidToken("bad token")
        return Reporter(address=token[5:].lower(), object_id="oid")


@pytest.fixture
def queue():
    return ReportQueue(":memory:")


def make_client(queue, settings=None, verifier=None, now=lambda: NOW):
    app = create_report_app(
        settings or make_settings(), verifier=verifier or FakeVerifier(), queue=queue, now=now
    )
    return app.test_client()


@pytest.fixture
def client(queue, sandbox):
    return make_client(queue)


def post(client, token="good:yossi@fabrikam.example", body=None, raw=EML, **kwargs):
    headers = {"Authorization": f"Bearer {token}"} if token is not None else {}
    if body is None:
        body = {"eml": base64.b64encode(raw).decode("ascii")}
    return client.post("/api/report", json=body, headers=headers, **kwargs)


# --- the endpoint -----------------------------------------------------------


def test_valid_report_is_queued_with_the_exact_bytes(client, queue):
    response = post(client, token="good:Yossi@Fabrikam.example")
    assert response.status_code == 202
    assert response.get_json() == {"status": "queued"}
    [report] = queue.pending()
    assert report.reporter == "yossi@fabrikam.example"
    assert report.raw == EML  # the original email, headers included


@pytest.mark.parametrize(
    "headers",
    [{}, {"Authorization": "Basic eW9zc2k6eA=="}, {"Authorization": "Bearer "}, {"Authorization": "Bearer forged"}],
)
def test_no_valid_token_no_report(client, queue, headers):
    response = client.post("/api/report", json={"eml": "QQ=="}, headers=headers)
    assert response.status_code == 401
    assert response.headers["WWW-Authenticate"].startswith("Bearer")
    assert queue.pending() == []


@pytest.mark.parametrize(
    "token", ["good:mallory@evil.example", "good:checker@fabrikam.example"]
)
def test_reporter_must_be_allowed_and_not_the_checker(client, queue, token):
    assert post(client, token=token).status_code == 403
    assert queue.pending() == []


def test_token_is_checked_before_the_body_is_read(queue, sandbox):
    verifier = FakeVerifier()
    client = make_client(queue, verifier=verifier)
    response = client.post("/api/report", data="not json", headers={"Authorization": "Bearer x"})
    assert response.status_code == 401


@pytest.mark.parametrize(
    "body",
    [
        {},
        {"eml": ""},
        {"eml": 12},
        {"eml": "not base64!!"},
        {"eml": "QQ"},  # bad padding
        ["eml"],
    ],
)
def test_malformed_body_is_refused(client, queue, body):
    assert post(client, body=body).status_code == 400
    assert queue.pending() == []


def test_non_json_body_is_refused(client, queue):
    response = client.post(
        "/api/report",
        data=base64.b64encode(EML),
        headers={"Authorization": "Bearer good:yossi@fabrikam.example", "Content-Type": "text/plain"},
    )
    assert response.status_code == 400


def test_size_limits(queue, sandbox, monkeypatch):
    monkeypatch.setattr(report_app, "MAX_EMAIL_BYTES", 1000)
    monkeypatch.setattr(report_app, "MAX_BODY_BYTES", 2000)
    client = make_client(queue)
    # Decoded email over the limit, request under it.
    assert post(client, raw=b"x" * 1001).status_code == 413
    # Request itself over the limit: refused before it is read.
    response = post(client, raw=b"x" * 3000)
    assert response.status_code == 413
    assert response.get_json() == {"status": "too_large"}
    assert post(client, raw=b"x" * 1000).status_code == 202


def test_hourly_limits(queue, sandbox):
    clock = [NOW]
    client = make_client(queue, now=lambda: clock[0])
    codes = [post(client).status_code for _ in range(4)]
    assert codes == [202, 202, 202, 429]  # 3 per reporter per hour
    response = post(client)
    assert response.headers["Retry-After"] == "3600"
    codes = [post(client, token="good:dana@fabrikam.example").status_code for _ in range(3)]
    assert codes == [202, 202, 429]  # 5 in total per hour
    clock[0] = NOW + timedelta(hours=1, seconds=1)
    assert post(client).status_code == 202


def test_api_responses_are_not_cached_and_allow_only_our_origin(client):
    response = post(client)
    assert response.headers["Cache-Control"] == "no-store"
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["Access-Control-Allow-Origin"] == BASE

    preflight = client.options(
        "/api/report",
        headers={"Origin": "https://evil.example", "Access-Control-Request-Method": "POST"},
    )
    assert preflight.status_code == 204
    assert preflight.headers["Access-Control-Allow-Origin"] == BASE
    assert preflight.headers["Access-Control-Allow-Methods"] == "POST"
    assert "Authorization" in preflight.headers["Access-Control-Allow-Headers"]
    assert "Access-Control-Allow-Credentials" not in preflight.headers


def test_only_post_is_accepted(client):
    assert client.get("/api/report").status_code == 405


def test_with_a_real_signed_token(queue, sandbox):
    """The API wired to the real verifier, with keys generated here."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(key.public_key())) | {"kid": "k1"}
    now = NOW.timestamp()
    verifier = EntraTokenVerifier(
        tenant_id=TENANT, client_id=CLIENT, scope="Report.Submit",
        fetch=lambda url: {"keys": [jwk]}, clock=lambda: now,
    )
    client = make_client(queue, verifier=verifier)
    claims = {
        "aud": CLIENT, "iss": issuer(TENANT), "tid": TENANT, "ver": "2.0", "scp": "Report.Submit",
        "oid": "u1", "preferred_username": "dana@fabrikam.example",
        "iat": now, "nbf": now, "exp": now + 600,
    }
    good = jwt.encode(claims, key, algorithm="RS256", headers={"kid": "k1"})
    assert post(client, token=good).status_code == 202
    other_app = jwt.encode(claims | {"aud": "bbbbbbbb-bbbb-cccc-dddd-eeeeeeeeeeee"}, key,
                           algorithm="RS256", headers={"kid": "k1"})
    assert post(client, token=other_app).status_code == 401
    assert [r.reporter for r in queue.pending()] == ["dana@fabrikam.example"]


# --- the add-in files ---------------------------------------------------------


def test_manifest_is_valid_xml_for_a_spam_reporting_add_in(client):
    response = client.get("/addin/manifest.xml")
    assert response.status_code == 200
    assert response.mimetype == "application/xml"
    root = ET.fromstring(response.data)
    assert root.tag == f"{OFFICE_NS}OfficeApp"
    assert re.fullmatch(r"[0-9a-f-]{36}", root.find(f"{OFFICE_NS}Id").text)
    assert root.find(f"{OFFICE_NS}Permissions").text == "ReadItem"  # least privilege
    text = response.data.decode("utf-8")
    assert 'xsi:type="ReportPhishingCommandSurface"' in text
    assert "<FunctionName>onSpamReport</FunctionName>" in text
    assert 'DefaultMinVersion="1.14"' in text
    urls = re.findall(r'DefaultValue="(https?://[^"]+)"', text)
    assert urls and all(u.startswith(BASE + "/addin/") for u in urls)
    assert "MoreInfo" not in text  # only with REPORT_MORE_INFO_URL


def test_manifest_escapes_settings_and_is_stable(queue, sandbox):
    settings = make_settings(provider_name='Sec & "Ops" <team>', more_info_url="https://intra.example/help?a=1&b=2")
    first = make_client(queue, settings=settings).get("/addin/manifest.xml").data
    root = ET.fromstring(first)  # still well-formed
    assert root.find(f"{OFFICE_NS}ProviderName").text == 'Sec & "Ops" <team>'
    assert b"MoreInfoUrl" in first and b"a=1&amp;b=2" in first
    second = make_client(ReportQueue(":memory:"), settings=settings).get("/addin/manifest.xml").data
    assert first == second  # same Id on every start


def test_handler_bundles_msal_and_our_settings(client):
    response = client.get("/addin/spamreporting.js")
    assert response.mimetype == "application/javascript"
    js = response.data.decode("utf-8")
    assert js.startswith("/*! @azure/msal-browser v5.32.0")
    assert "createNestablePublicClientApplication" in js
    handler = js[js.index("Suspicious email checker"):]
    config = json.loads(re.search(r"var CONFIG = (\{.*?\});\n", handler).group(1))
    assert config["clientId"] == CLIENT
    assert config["authority"] == f"https://login.microsoftonline.com/{TENANT}"
    assert config["scope"] == f"api://{CLIENT}/Report.Submit"
    assert config["endpoint"] == f"{BASE}/api/report"
    assert "checker@fabrikam.example" in config["texts"]["failed"]  # the fallback address
    assert 'Office.actions.associate("onSpamReport", onSpamReport)' in handler
    assert "getAsFileAsync" in handler


def test_handler_settings_cannot_break_out_of_the_script(queue, sandbox):
    settings = make_settings(reply_from="</script><script>alert(1)</script>@x.example")
    js = make_client(queue, settings=settings).get("/addin/spamreporting.js").data.decode("utf-8")
    handler = js[js.index("Suspicious email checker"):]
    assert "</script>" not in handler and "<script>" not in handler


def test_commands_page_loads_office_js_and_the_handler(client):
    response = client.get("/addin/commands.html")
    html = response.data.decode("utf-8")
    assert f'<script src="{OFFICE_JS}"></script>' in html
    assert '<script src="spamreporting.js"></script>' in html
    assert OFFICE_JS.startswith("https://")


def test_well_known_file_allows_the_handler(client):
    response = client.get("/.well-known/microsoft-officeaddins-allowed.json")
    assert response.mimetype == "application/json"
    assert json.loads(response.data) == {"allowed": [f"{BASE}/addin/spamreporting.js"]}


def test_icons(client):
    for size in (16, 32, 64, 80, 128):
        response = client.get(f"/addin/icon-{size}.png")
        assert response.status_code == 200
        assert response.data.startswith(b"\x89PNG")
    assert client.get("/addin/icon-17.png").status_code == 404


def test_nothing_else_is_served(client):
    for path in ("/", "/addin/", "/addin/handler.js", "/addin/vendor/msal-browser.min.js", "/admin"):
        assert client.get(path).status_code == 404, path


# --- settings -------------------------------------------------------------------


@pytest.fixture
def env(monkeypatch):
    for name in ("REPORT_API_SCOPE", "REPORT_QUEUE_PATH", "REPORT_MORE_INFO_URL", "REPLY_FROM",
                 "IMAP_USER", "REPORT_PROVIDER_NAME"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("REPORT_PUBLIC_URL", BASE + "/")
    monkeypatch.setenv("ENTRA_TENANT_ID", TENANT.upper())
    monkeypatch.setenv("ENTRA_CLIENT_ID", CLIENT)
    monkeypatch.setenv("ALLOWED_SENDERS", "@fabrikam.example")
    return monkeypatch


def test_settings_from_env(env):
    settings = ReportSettings.from_env()
    assert settings.public_url == BASE
    assert settings.tenant_id == TENANT
    assert settings.full_scope == f"api://{CLIENT}/Report.Submit"
    assert settings.queue_path == "data/reports.sqlite3"
    assert settings.addin_id == ReportSettings.from_env().addin_id


@pytest.mark.parametrize(
    "name,value",
    [
        ("REPORT_PUBLIC_URL", "http://report.fabrikam.example"),
        ("REPORT_PUBLIC_URL", "https://report.fabrikam.example/addin"),
        ("REPORT_PUBLIC_URL", "https://user:pw@report.fabrikam.example"),
        ("REPORT_PUBLIC_URL", ""),
        ("ENTRA_TENANT_ID", "common"),
        ("ENTRA_CLIENT_ID", "my-app"),
        ("ALLOWED_SENDERS", ""),
        ("REPORT_API_SCOPE", "api://x/Report.Submit"),
        ("REPORT_MORE_INFO_URL", "javascript:alert(1)"),
    ],
)
def test_bad_settings_are_refused(env, name, value):
    env.setenv(name, value)
    with pytest.raises(ConfigError):
        ReportSettings.from_env()
