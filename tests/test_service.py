"""The mailbox service: gate, storage, Hebrew reply, loop, IMAP/SMTP clients.

No server is contacted: the mailbox and SMTP are fakes, SQLite runs in
memory, and the sandbox fixture fails any test that opens a socket or
writes a file.
"""

from __future__ import annotations

import email
import re
from datetime import datetime, timedelta, timezone
from email import policy
from email.message import EmailMessage
from email.utils import make_msgid
from pathlib import Path

import pytest

from conftest import load_fixture
from emailcheck.parser import MAX_EMAIL_BYTES, message_from_bytes
from emailcheck.pipeline import ConfigError, Sources
from emailcheck.service import hebrew
from emailcheck.service.config import ServiceConfig, load_env_file
from emailcheck.service.gate import check_submission, is_allowed
from emailcheck.service.mail import IncomingMessage, ImapMailbox, SmtpSender
from emailcheck.service.reply import compose_failure_reply, compose_verdict_reply
from emailcheck.service.runner import poll_once, process_message
from emailcheck.service.store import Store
from emailcheck.signals import AnalyzerResult, Signal
from emailcheck.verdict import RULES, decide

NOW = datetime(2026, 12, 28, 10, 0, tzinfo=timezone.utc)
SRC = Path(__file__).parent.parent / "src" / "emailcheck"
OUR_AUTH = "mx.fabrikam.example; dkim=pass header.d=fabrikam.example; dmarc=pass header.from=fabrikam.example"


def make_config(**overrides) -> ServiceConfig:
    values = dict(
        imap_host="imap.test",
        imap_port=993,
        imap_user="checker@fabrikam.example",
        imap_password="x",
        imap_folder="INBOX",
        smtp_host="smtp.test",
        smtp_port=587,
        smtp_user="checker@fabrikam.example",
        smtp_password="x",
        smtp_security="starttls",
        reply_from="checker@fabrikam.example",
        allowed_senders=frozenset({"@fabrikam.example"}),
        require_sender_auth=True,
        trusted_authserv_ids=frozenset({"mx.fabrikam.example"}),
        rate_limit_per_sender_per_hour=3,
        rate_limit_total_per_hour=5,
        database_path=":memory:",
        raw_retention_days=30,
        poll_seconds=60,
        delete_from_mailbox=True,
        security_contact="",
    )
    values.update(overrides)
    return ServiceConfig(**values)


def submission(
    sender: str = "yossi@fabrikam.example",
    auth: str | None = OUR_AUTH,
    fixture: str = "ceo_fraud_he.eml",
    message_id: str | None = None,
    **headers: str,
) -> bytes:
    """An employee's forward-as-attachment of a fixture."""
    msg = EmailMessage()
    msg["From"] = sender
    msg["To"] = "checker@fabrikam.example"
    msg["Subject"] = "Fwd: is this real?"
    msg["Message-ID"] = message_id or make_msgid(domain="fabrikam.example")
    if auth:
        msg["Authentication-Results"] = auth
    for name, value in headers.items():
        msg[name.replace("_", "-")] = value
    msg.set_content("Is this real?")
    msg.add_attachment(email.message_from_bytes(load_fixture(fixture), policy=policy.default))
    return msg.as_bytes()


class FakeHistory:
    def __init__(self, seen=(), sender_count=0, total_count=0) -> None:
        self.seen, self.sender_count, self.total_count = set(seen), sender_count, total_count

    def seen_message_id(self, message_id):
        return message_id in self.seen

    def count_accepted_since(self, since, forwarder=None):
        return self.sender_count if forwarder else self.total_count


def gate(raw: bytes, config=None, history=None):
    return check_submission(message_from_bytes(raw), config or make_config(), history or FakeHistory(), NOW)


# --- gate ---------------------------------------------------------------------


def test_gate_accepts_authenticated_allowed_sender():
    decision = gate(submission())
    assert decision.accepted
    assert decision.forwarder == "yossi@fabrikam.example"


@pytest.mark.parametrize(
    "auth",
    [
        "mx.fabrikam.example; dmarc=pass header.from=fabrikam.example",
        "mx.fabrikam.example; dkim=pass header.d=mail.fabrikam.example",
    ],
)
def test_gate_accepts_dmarc_or_aligned_dkim(auth):
    assert gate(submission(auth=auth)).accepted


@pytest.mark.parametrize(
    "auth, why",
    [
        (None, "no authentication results at all"),
        ("evil.example; dmarc=pass header.from=fabrikam.example", "header written by the sender"),
        ("mx.fabrikam.example; dmarc=fail header.from=fabrikam.example", "DMARC failed"),
        ("mx.fabrikam.example; dmarc=pass header.from=evil.example", "DMARC passed for another domain"),
        ("mx.fabrikam.example; dkim=pass header.d=evil.example", "DKIM signed by another domain"),
        ("mx.fabrikam.example; spf=pass smtp.mailfrom=fabrikam.example", "SPF alone checks the envelope, not From"),
    ],
)
def test_gate_rejects_forged_forwarder(auth, why):
    decision = gate(submission(auth=auth))
    assert not decision.accepted, why
    assert decision.reason == "sender_not_authenticated"


def test_gate_auth_can_be_turned_off():
    config = make_config(require_sender_auth=False)
    assert gate(submission(auth=None), config).accepted


@pytest.mark.parametrize(
    "sender",
    ["mallory@evil.example", "x@sub.fabrikam.example", "x@fabrikam.example.evil.example"],
)
def test_gate_rejects_senders_not_allowed(sender):
    assert gate(submission(sender=sender)).reason == "sender_not_allowed"


def test_allow_list_addresses_and_domains():
    allowed = frozenset({"alice@corp.example", "@fabrikam.example"})
    assert is_allowed("ALICE@corp.example", allowed)
    assert is_allowed("bob@fabrikam.example", allowed)
    assert not is_allowed("bob@corp.example", allowed)


@pytest.mark.parametrize(
    "headers, reason",
    [
        ({"Auto_Submitted": "auto-replied"}, "auto_submitted"),
        ({"Precedence": "bulk"}, "bulk_or_list"),
        ({"List_Id": "<news.fabrikam.example>"}, "bulk_or_list"),
        ({"Return_Path": "<>"}, "bounce"),
    ],
)
def test_gate_drops_automatic_mail(headers, reason):
    assert gate(submission(**headers)).reason == reason


def test_gate_allows_auto_submitted_no():
    assert gate(submission(Auto_Submitted="no")).accepted


@pytest.mark.parametrize("sender", ["mailer-daemon@fabrikam.example", "checker@fabrikam.example"])
def test_gate_never_answers_robots_or_itself(sender):
    assert not gate(submission(sender=sender)).accepted


def test_gate_rejects_several_from_addresses():
    raw = submission(sender="a@fabrikam.example, b@fabrikam.example")
    assert gate(raw).reason == "no_single_sender"


def test_gate_drops_duplicates_and_rate_limits():
    raw = submission(message_id="<dup@fabrikam.example>")
    assert gate(raw, history=FakeHistory(seen={"<dup@fabrikam.example>"})).reason == "duplicate"
    assert gate(raw, history=FakeHistory(sender_count=3)).reason == "rate_limited_sender"
    assert gate(raw, history=FakeHistory(total_count=5)).reason == "rate_limited_total"


# --- config -------------------------------------------------------------------

ENV = {
    "IMAP_HOST": "imap.test",
    "IMAP_USER": "Checker@fabrikam.example",
    "IMAP_PASSWORD": "secret",
    "SMTP_HOST": "smtp.test",
    "ALLOWED_SENDERS": "alice@fabrikam.example, @corp.example",
    "TRUSTED_AUTHSERV_IDS": "mx.fabrikam.example",
}


@pytest.fixture
def env(monkeypatch):
    for name in list(__import__("os").environ):
        if name.startswith(("IMAP_", "SMTP_", "REPLY_", "RATE_", "REQUIRE_", "POLL_", "ALLOWED_")):
            monkeypatch.delenv(name)
    for name, value in ENV.items():
        monkeypatch.setenv(name, value)
    return monkeypatch


def test_config_from_env_defaults(env):
    config = ServiceConfig.from_env()
    assert config.allowed_senders == {"alice@fabrikam.example", "@corp.example"}
    assert config.reply_from == "checker@fabrikam.example"
    assert config.smtp_user == "Checker@fabrikam.example"
    assert config.smtp_security == "starttls"
    assert config.require_sender_auth is True
    assert config.raw_retention_days == 30


def test_config_port_465_means_ssl(env):
    env.setenv("SMTP_PORT", "465")
    assert ServiceConfig.from_env().smtp_security == "ssl"


@pytest.mark.parametrize(
    "change",
    [
        {"IMAP_HOST": ""},
        {"ALLOWED_SENDERS": ""},
        {"TRUSTED_AUTHSERV_IDS": ""},  # auth required, nothing to trust
        {"RATE_LIMIT_PER_SENDER_PER_HOUR": "many"},
        {"REQUIRE_SENDER_AUTH": "maybe"},
        {"SMTP_SECURITY": "none"},
        {"POLL_SECONDS": "1"},
    ],
)
def test_config_rejects_bad_settings(env, change):
    for name, value in change.items():
        env.setenv(name, value)
    with pytest.raises(ConfigError):
        ServiceConfig.from_env()


def test_load_env_file_does_not_override(tmp_path, monkeypatch):
    path = tmp_path / ".env"
    path.write_text(
        "# comment\nexport FIRST_X=one\nSECOND_X='two words'\nTHIRD_X=\"3\"\nNOT A LINE\nKEPT_X=new\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("KEPT_X", "old")
    for name in ("FIRST_X", "SECOND_X", "THIRD_X"):
        monkeypatch.delenv(name, raising=False)
    load_env_file(path)
    import os

    assert (os.environ["FIRST_X"], os.environ["SECOND_X"], os.environ["THIRD_X"]) == ("one", "two words", "3")
    assert os.environ["KEPT_X"] == "old"


def test_load_env_file_missing_is_fine(tmp_path):
    load_env_file(tmp_path / "nope.env")


# --- store --------------------------------------------------------------------


def test_store_history_and_rejections(sandbox):
    store = Store(":memory:")
    store.record_rejected(NOW, "sender_not_allowed", "x@evil.example", "<r@x>")
    store.record_processed(NOW, status="replied", reason="accepted", forwarder="a@f.example",
                           message_id="<m1@f>", raw=b"raw", verdict="malicious")
    assert store.seen_message_id("<m1@f>")
    assert not store.seen_message_id("<r@x>")  # rejected ones do not count
    assert store.count_accepted_since(NOW - timedelta(hours=1)) == 1
    assert store.count_accepted_since(NOW - timedelta(hours=1), "a@f.example") == 1
    assert store.count_accepted_since(NOW + timedelta(seconds=1)) == 0
    rejected = store.row(1)
    assert rejected["raw"] is None and rejected["details"] is None


def test_retention_removes_content_and_keeps_measurements(sandbox):
    store = Store(":memory:")
    old = store.record_processed(
        NOW - timedelta(days=31), status="replied", reason="accepted", forwarder="a@f.example",
        message_id="<old@f>", raw=b"old raw", verdict="suspicious", rules=["warning_sign"],
        signals=[("content_urgency", "low")], details={"quoted": "text"},
    )
    new = store.record_processed(
        NOW - timedelta(days=29), status="replied", reason="accepted", forwarder="a@f.example",
        message_id="<new@f>", raw=b"new raw", verdict="malicious", details={"q": 1},
    )
    assert store.purge_content(NOW, 30) == 1
    assert store.purge_content(NOW, 30) == 0  # nothing left to purge
    gone, kept = store.row(old), store.row(new)
    assert gone["raw"] is None and gone["details"] is None and gone["content_purged_at"]
    assert gone["verdict"] == "suspicious" and gone["rules"] == '["warning_sign"]'
    assert kept["raw"] == b"new raw"


def test_stats(sandbox):
    store = Store(":memory:")
    store.record_rejected(NOW, "sender_not_allowed", None, None)
    for level, rules in (("malicious", ["known_bad"]), ("malicious", ["known_bad", "disguised_file"])):
        store.record_processed(NOW, status="replied", reason="accepted", forwarder="a@f",
                               message_id=None, raw=b"", verdict=level, rules=rules)
    stats = store.stats()
    assert stats.total == 3
    assert stats.by_status == {"replied": 2, "rejected": 1}
    assert stats.by_verdict == {"malicious": 2}
    assert stats.by_rule == {"known_bad": 2, "disguised_file": 1}


# --- Hebrew texts cover everything --------------------------------------------


def _static_signal_names() -> set[str]:
    names: set[str] = set()
    pattern = re.compile(r'"([a-z][a-z0-9_]+)",\s*"(low|medium|high)"')
    for path in (SRC / "analyzers").glob("*.py"):
        names |= {m.group(1) for m in pattern.finditer(path.read_text(encoding="utf-8"))}
    return names


def test_every_signal_has_hebrew_text():
    names = _static_signal_names()
    assert len(names) > 60  # the scan found the analyzers' signals
    names |= {f"url_lookalike_{k}" for k in ("homoglyph", "typo", "brand_in_subdomain", "brand_in_name")}
    names |= {f"{m}_{r}" for m in ("spf", "dkim", "dmarc") for r in ("fail", "softfail", "none", "not_reported")}
    missing = sorted(n for n in names if hebrew.signal_text(n) == hebrew.GENERIC_SIGNAL)
    assert missing == []


def test_every_rule_and_caveat_has_hebrew_text():
    assert {rule.id for rule in RULES} == set(hebrew.RULES)
    produced = {c.id for c in decide([AnalyzerResult.not_analyzed("headers", "x")]).caveats}
    produced |= {c.id for c in decide([AnalyzerResult("headers", "analyzed", [
        Signal("dns_lookup_failed", "info", "x"), Signal("model_refused", "info", "x")])]).caveats}
    produced.add("not_proof_of_safety")
    assert produced == set(hebrew.CAVEATS)


# --- reply --------------------------------------------------------------------


def _bodies(msg: EmailMessage) -> tuple[str, str]:
    return msg.get_body(("plain",)).get_content(), msg.get_body(("html",)).get_content()


def test_verdict_reply_is_hebrew_and_quotes_nothing_from_the_email():
    signals = [
        Signal("link_text_mismatch", "high", 'Link text shows "bank.example" but goes to hxxp://evil[.]example'),
        Signal("content_credential_request", "medium", 'asks: "Verify your password"'),
    ]
    verdict = decide([AnalyzerResult("links", "analyzed", signals[:1]),
                      AnalyzerResult("content", "analyzed", signals[1:])])
    msg = compose_verdict_reply(
        verdict=verdict,
        checked_subject="Verify now <script>alert(1)</script> http://evil.example/login",
        reply_from="checker@fabrikam.example",
        to="yossi@fabrikam.example",
        in_reply_to="<fwd-1@fabrikam.example>",
        now=NOW,
        security_contact="security@fabrikam.example",
    )
    text, page = _bodies(msg)
    assert msg["Subject"] == "תוצאת בדיקה: ההודעה זדונית"
    assert msg["Auto-Submitted"] == "auto-replied"
    assert msg["In-Reply-To"] == "<fwd-1@fabrikam.example>"
    assert "ההודעה מבקשת פרטי התחברות" in text
    assert hebrew.SIGNALS["link_text_mismatch"] in text
    assert "security@fabrikam.example" in text
    # No English explanation, no live link, no raw HTML from the email.
    assert "Verify your password" not in text + page
    assert "http://evil.example" not in text + page
    assert "hxxp://evil[.]example/login" in text
    assert "<script>" not in page and "&lt;script&gt;" in page
    assert 'dir="rtl"' in page
    assert f"    • {hebrew.SIGNALS['link_text_mismatch']}" in text.splitlines()
    assert f"<ul><li>{hebrew.SIGNALS['link_text_mismatch']}" in page  # nested under its reason


def test_no_signs_reply_says_it_is_not_proof():
    verdict = decide([AnalyzerResult(a, "analyzed", []) for a in ("headers", "links", "attachments", "content")])
    text, _ = _bodies(compose_verdict_reply(
        verdict=verdict, checked_subject="", reply_from="c@f.example", to="y@f.example",
        in_reply_to=None, now=NOW))
    assert "לא נמצאו סימנים חשודים" in text
    assert hebrew.CAVEATS["not_proof_of_safety"] in text
    assert "(ללא נושא)" in text


def test_failure_reply():
    msg = compose_failure_reply(reply_from="c@f.example", to="y@f.example", in_reply_to=None, now=NOW)
    text, _ = _bodies(msg)
    assert msg["Subject"] == "תוצאת בדיקה: הבדיקה לא הושלמה"
    assert hebrew.FAILURE[0] in text


# --- the loop -----------------------------------------------------------------


class FakeMailbox:
    def __init__(self, messages: list[IncomingMessage]) -> None:
        self.messages = list(messages)
        self.done_uids: list[str] = []
        self.closed = 0

    def fetch_new(self):
        return [m for m in self.messages if m.uid not in self.done_uids]

    def done(self, uid):
        self.done_uids.append(uid)

    def close(self):
        self.closed += 1


class FakeSender:
    def __init__(self, fail: bool = False) -> None:
        self.sent: list[EmailMessage] = []
        self.fail = fail

    def send(self, message):
        if self.fail:
            raise OSError("SMTP down")
        self.sent.append(message)


def run(mailbox, sender, store, config=None):
    return poll_once(
        config=config or make_config(),
        store=store,
        open_mailbox=lambda: mailbox,
        sender=sender,
        sources=Sources(),
        now=lambda: NOW,
    )


def test_poll_end_to_end(sandbox):
    mailbox = FakeMailbox([
        IncomingMessage("1", submission(), 1000),
        IncomingMessage("2", submission(sender="mallory@evil.example"), 1000),
        IncomingMessage("3", None, MAX_EMAIL_BYTES + 1),
        IncomingMessage("4", submission(auth="evil.example; dmarc=pass header.from=fabrikam.example"), 1000),
    ])
    sender, store = FakeSender(), Store(":memory:")
    outcomes = run(mailbox, sender, store)

    assert outcomes == [
        "replied:malicious",
        "rejected:sender_not_allowed",
        "rejected:too_large",
        "rejected:sender_not_authenticated",
    ]
    [reply] = sender.sent  # only the real employee gets an answer
    assert reply["To"] == "yossi@fabrikam.example"
    assert "ההודעה זדונית" in reply["Subject"]
    assert mailbox.done_uids == ["1", "2", "3", "4"]
    assert mailbox.closed == 1
    replied = store.row(1)
    assert replied["verdict"] == "malicious"
    assert "ceo_fraud_pattern" in replied["rules"]
    assert replied["raw"]  # kept for 30 days
    assert store.row(2)["raw"] is None  # never keep mail from strangers


def test_same_message_is_answered_once(sandbox):
    raw = submission(message_id="<once@fabrikam.example>")
    sender, store = FakeSender(), Store(":memory:")
    run(FakeMailbox([IncomingMessage("1", raw, 100)]), sender, store)
    outcomes = run(FakeMailbox([IncomingMessage("9", raw, 100)]), sender, store)  # delivered again
    assert outcomes == ["rejected:duplicate"]
    assert len(sender.sent) == 1


def test_rate_limit_stops_replies(sandbox):
    mailbox = FakeMailbox([IncomingMessage(str(i), submission(), 100) for i in range(5)])
    sender, store = FakeSender(), Store(":memory:")
    outcomes = run(mailbox, sender, store)
    assert outcomes.count("rejected:rate_limited_sender") == 2
    assert len(sender.sent) == 3


def test_smtp_failure_leaves_message_for_next_poll(sandbox):
    mailbox = FakeMailbox([IncomingMessage("1", submission(), 100)])
    store = Store(":memory:")
    assert run(mailbox, FakeSender(fail=True), store) == ["retry"]
    assert mailbox.done_uids == []
    assert store.stats().total == 0
    working = FakeSender()
    assert run(mailbox, working, store) == ["replied:malicious"]
    assert len(working.sent) == 1


def test_analysis_crash_still_answers(sandbox, monkeypatch):
    import emailcheck.service.runner as runner

    def boom(*args, **kwargs):
        raise RuntimeError("parser bug")

    monkeypatch.setattr(runner, "analyze", boom)
    sender, store = FakeSender(), Store(":memory:")
    outcome = process_message(IncomingMessage("1", submission(), 100), config=make_config(),
                              store=store, sender=sender, sources=Sources(), now=NOW)
    assert outcome == "failed:analysis_error"
    assert sender.sent[0]["Subject"] == "תוצאת בדיקה: הבדיקה לא הושלמה"
    assert store.row(1)["status"] == "failed"


def test_poll_applies_retention(sandbox):
    store = Store(":memory:")
    store.record_processed(NOW - timedelta(days=40), status="replied", reason="accepted",
                           forwarder="a@f", message_id=None, raw=b"x")
    run(FakeMailbox([]), FakeSender(), store)
    assert store.row(1)["raw"] is None


# --- IMAP and SMTP clients ----------------------------------------------------


class FakeImap:
    def __init__(self, messages: dict[str, bytes], select_status="OK") -> None:
        self.messages = messages
        self.calls: list[tuple] = []
        self.select_status = select_status

    def login(self, user, password):
        self.calls.append(("login", user))

    def select(self, folder):
        self.calls.append(("select", folder))
        return self.select_status, [b""]

    def uid(self, command, *args):
        self.calls.append(("uid", command, *args))
        if command == "SEARCH":
            return "OK", [b" ".join(k.encode() for k in self.messages)]
        if command == "FETCH" and args[1] == "(RFC822.SIZE)":
            size = len(self.messages[args[0]])
            return "OK", [f"1 (UID {args[0]} RFC822.SIZE {size})".encode()]
        if command == "FETCH":
            return "OK", [(f"1 (UID {args[0]} BODY[] {{n}}".encode(), self.messages[args[0]]), b")"]
        if command == "STORE":
            return "OK", [b""]
        raise AssertionError(command)

    def expunge(self):
        self.calls.append(("expunge",))

    def close(self):
        self.calls.append(("close",))

    def logout(self):
        self.calls.append(("logout",))


def imap_box(fake, **kwargs):
    def connect(host, port, ssl_context, timeout):
        assert ssl_context.check_hostname  # verified TLS
        return fake

    return ImapMailbox("imap.test", 993, "u", "p", connect=connect, **kwargs)


def test_imap_fetch_peeks_and_skips_huge_messages(sandbox, monkeypatch):
    import emailcheck.service.mail as mail

    monkeypatch.setattr(mail, "MAX_EMAIL_BYTES", 10)
    fake = FakeImap({"7": b"small", "8": b"x" * 50})
    messages = imap_box(fake).fetch_new()
    assert [(m.uid, m.raw) for m in messages] == [("7", b"small"), ("8", None)]
    fetched = [c for c in fake.calls if c[:2] == ("uid", "FETCH")]
    assert ("uid", "FETCH", "7", "(BODY.PEEK[])") in fetched
    assert ("uid", "FETCH", "8", "(BODY.PEEK[])") not in fetched  # never downloaded


def test_imap_done_deletes_or_only_marks_seen(sandbox):
    fake = FakeImap({})
    imap_box(fake).done("7")
    assert ("uid", "STORE", "7", "+FLAGS", r"(\Seen \Deleted)") in fake.calls
    assert ("expunge",) in fake.calls

    fake = FakeImap({})
    imap_box(fake, delete_when_done=False).done("7")
    assert ("uid", "STORE", "7", "+FLAGS", r"(\Seen)") in fake.calls
    assert ("expunge",) not in fake.calls


def test_imap_bad_folder_raises(sandbox):
    with pytest.raises(RuntimeError):
        imap_box(FakeImap({}, select_status="NO"))


class FakeSmtp:
    instances: list[FakeSmtp] = []

    def __init__(self, host, port, timeout=None, context=None):
        self.calls: list[str] = []
        self.context = context
        FakeSmtp.instances.append(self)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.calls.append("quit")

    def starttls(self, context):
        assert context.check_hostname
        self.calls.append("starttls")

    def login(self, user, password):
        self.calls.append("login")

    def send_message(self, message):
        self.calls.append("send")


def test_smtp_starttls_before_login(sandbox):
    FakeSmtp.instances.clear()
    SmtpSender("smtp.test", 587, "u", "p", smtp_factory=FakeSmtp).send(EmailMessage())
    assert FakeSmtp.instances[0].calls == ["starttls", "login", "send", "quit"]


def test_smtp_ssl_mode(sandbox):
    FakeSmtp.instances.clear()
    SmtpSender("smtp.test", 465, "u", "p", security="ssl", smtp_ssl_factory=FakeSmtp).send(EmailMessage())
    [client] = FakeSmtp.instances
    assert client.context.check_hostname
    assert client.calls == ["login", "send", "quit"]
