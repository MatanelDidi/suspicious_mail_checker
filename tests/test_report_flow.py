"""A report from the Outlook button, from the API to the Hebrew reply.

Offline: the API's token check is a fake, the queue and results database
are in memory, the mailbox and SMTP are fakes, analysis runs without
network sources.
"""

from __future__ import annotations

import base64

import pytest

from conftest import load_fixture
from emailcheck.pipeline import Sources
from emailcheck.report.app import create_report_app
from emailcheck.report.queue import QueuedReport, ReportQueue
from emailcheck.service.mail import IncomingMessage
from emailcheck.service.runner import poll_once, process_report, report_dedupe_key
from emailcheck.service.store import Store
from test_report_api import FakeVerifier, make_settings
from test_service import NOW, FakeMailbox, FakeSender, make_config, submission

EML = load_fixture("ceo_fraud_he.eml")


def report(raw: bytes = EML, reporter: str = "dana@fabrikam.example", report_id: int = 1) -> QueuedReport:
    return QueuedReport(report_id, NOW.isoformat(), reporter, raw)


def handle(item: QueuedReport, store: Store, sender: FakeSender, config=None) -> str:
    return process_report(
        item, config=config or make_config(), store=store, sender=sender, sources=Sources(), now=NOW
    )


def test_button_report_gets_a_full_header_analysis_and_a_hebrew_reply(sandbox):
    store, sender = Store(":memory:"), FakeSender()
    assert handle(report(), store, sender) == "replied:malicious"

    [reply] = sender.sent
    assert reply["To"] == "dana@fabrikam.example"
    assert reply["In-Reply-To"] is None  # nothing the employee sent to answer
    assert "שדיווחתם עליה" in reply.get_body(("plain",)).get_content()

    row = store.row(1)
    assert row["forward_type"] == "report_button"
    assert row["forwarder"] == "dana@fabrikam.example"
    assert row["raw"] == EML
    import json

    details = json.loads(row["details"])
    assert details["original"]["headers_unavailable"] is False  # the phase's "done when"
    header_results = [r for r in details["results"] if r["analyzer"] == "headers"]
    assert header_results and header_results[0]["status"] != "not_analyzed"


def test_same_email_from_the_same_reporter_is_answered_once(sandbox):
    store, sender = Store(":memory:"), FakeSender()
    assert handle(report(), store, sender).startswith("replied:")
    assert handle(report(report_id=2), store, sender) == "rejected:duplicate"
    # Another employee reporting the same phishing email still gets an answer.
    assert handle(report(reporter="yossi@fabrikam.example", report_id=3), store, sender).startswith("replied:")
    assert len(sender.sent) == 2


def test_dedupe_key_without_message_id_uses_the_content():
    no_id = b"From: a@b.example\r\nSubject: hi\r\n\r\nbody\r\n"
    assert report_dedupe_key("dana@fabrikam.example", no_id) == report_dedupe_key("DANA@fabrikam.example", no_id)
    assert report_dedupe_key("dana@fabrikam.example", no_id) != report_dedupe_key(
        "dana@fabrikam.example", no_id + b"x"
    )
    assert report_dedupe_key("a@x", EML) != report_dedupe_key("b@x", EML)


def test_allow_list_is_checked_again_when_the_report_is_processed(sandbox):
    store, sender = Store(":memory:"), FakeSender()
    config = make_config(allowed_senders=frozenset({"yossi@fabrikam.example"}))
    assert handle(report(), store, sender, config) == "rejected:sender_not_allowed"
    assert sender.sent == []
    assert store.row(1)["raw"] is None


def test_button_and_mailbox_share_the_rate_limits(sandbox):
    store, sender = Store(":memory:"), FakeSender()
    config = make_config()  # 3 per sender per hour
    mailbox = FakeMailbox([IncomingMessage(str(i), submission(sender="dana@fabrikam.example"), 100) for i in range(2)])
    poll_once(config=config, store=store, open_mailbox=lambda: mailbox, sender=sender,
              sources=Sources(), now=lambda: NOW)
    assert handle(report(), store, sender, config).startswith("replied:")
    other = EML.replace(b"Message-ID:", b"X-Old-Message-ID:", 1)
    assert handle(report(raw=other, report_id=2), store, sender, config) == "rejected:rate_limited_sender"


def test_poll_processes_and_removes_queued_reports(sandbox):
    queue, store, sender = ReportQueue(":memory:"), Store(":memory:"), FakeSender()
    queue.add("dana@fabrikam.example", EML, NOW)
    outcomes = poll_once(config=make_config(), store=store, open_mailbox=lambda: FakeMailbox([]),
                         sender=sender, sources=Sources(), reports=queue, now=lambda: NOW)
    assert outcomes == ["replied:malicious"]
    assert queue.pending() == []  # the raw email now lives only in the results database


def test_failed_send_keeps_the_report_queued(sandbox):
    queue, store = ReportQueue(":memory:"), Store(":memory:")
    queue.add("dana@fabrikam.example", EML, NOW)
    outcomes = poll_once(config=make_config(), store=store, open_mailbox=lambda: FakeMailbox([]),
                         sender=FakeSender(fail=True), sources=Sources(), reports=queue, now=lambda: NOW)
    assert outcomes == ["retry"]
    assert len(queue.pending()) == 1
    assert store.stats().total == 0


def test_reports_are_processed_even_when_the_mailbox_is_down(sandbox):
    queue, store, sender = ReportQueue(":memory:"), Store(":memory:"), FakeSender()
    queue.add("dana@fabrikam.example", EML, NOW)

    def broken_mailbox():
        raise OSError("IMAP down")

    with pytest.raises(OSError):
        poll_once(config=make_config(), store=store, open_mailbox=broken_mailbox, sender=sender,
                  sources=Sources(), reports=queue, now=lambda: NOW)
    assert len(sender.sent) == 1
    assert queue.pending() == []


def test_end_to_end_from_the_button_to_the_reply(sandbox):
    """What the Outlook handler sends, through the API, the queue and the loop."""
    queue, store, sender = ReportQueue(":memory:"), Store(":memory:"), FakeSender()
    api = create_report_app(make_settings(), verifier=FakeVerifier(), queue=queue, now=lambda: NOW).test_client()
    response = api.post(
        "/api/report",
        json={"eml": base64.b64encode(EML).decode("ascii")},
        headers={"Authorization": "Bearer good:dana@fabrikam.example"},
    )
    assert response.status_code == 202

    outcomes = poll_once(config=make_config(), store=store, open_mailbox=lambda: FakeMailbox([]),
                         sender=sender, sources=Sources(), reports=queue, now=lambda: NOW)
    assert outcomes == ["replied:malicious"]
    assert sender.sent[0]["To"] == "dana@fabrikam.example"
    assert store.row(1)["forward_type"] == "report_button"


def test_dashboard_has_a_label_for_every_way_in():
    from typing import get_args

    from emailcheck.dashboard.app import FORWARD_LABELS
    from emailcheck.models import ForwardType

    assert set(get_args(ForwardType)) <= set(FORWARD_LABELS)
