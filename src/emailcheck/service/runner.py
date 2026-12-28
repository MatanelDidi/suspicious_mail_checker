"""The service loop: fetch, gate, analyze, reply, store, purge.

Two ways in, one way through: emails forwarded to the mailbox, and reports
from the Outlook button that the API queued (report/). Both pass their own
gate, then share the same analysis, reply and storage.

Order of operations for one message, and why:
1. Gate (gate.py). Rejected: record without content, mark done, no reply.
2. Analyze. If analysis crashes, the employee still gets an answer: a
   "could not check, be careful" reply, never silence.
3. Send the reply. If sending fails (SMTP down), the message is NOT marked
   done and nothing is recorded, so the next poll tries again.
4. Record, then mark the message done in the mailbox.

Logs carry ids, addresses and verdicts, never email content.
"""

from __future__ import annotations

import hashlib
import logging
import time
from collections.abc import Callable
from dataclasses import asdict
from datetime import datetime, timezone

from emailcheck.forward import parse_submission
from emailcheck.models import Address, Submission, to_dict
from emailcheck.parser import MAX_EMAIL_BYTES, header_value, message_from_bytes, parse_email
from emailcheck.pipeline import Sources, analyze
from emailcheck.report.queue import QueuedReport, ReportQueue
from emailcheck.service.config import ServiceConfig
from emailcheck.service.gate import check_report, check_submission
from emailcheck.service.mail import IncomingMessage, Mailbox, MailSender
from emailcheck.service.reply import compose_failure_reply, compose_verdict_reply
from emailcheck.service.store import Store

log = logging.getLogger("emailcheck.service")


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def process_message(
    incoming: IncomingMessage,
    *,
    config: ServiceConfig,
    store: Store,
    sender: MailSender,
    sources: Sources,
    now: datetime,
) -> str:
    """Handle one message from the mailbox. Returns what happened, for logs and tests.

    Raises only when the reply could not be sent; the caller then leaves the
    message in the mailbox for the next poll.
    """
    if incoming.raw is None:
        store.record_rejected(now, "too_large", None, None)
        return "rejected:too_large"

    outer = message_from_bytes(incoming.raw)
    decision = check_submission(outer, config, store, now)
    if not decision.accepted:
        store.record_rejected(now, decision.reason, decision.forwarder, decision.message_id)
        return f"rejected:{decision.reason}"
    assert decision.forwarder is not None
    raw = incoming.raw
    return _analyze_and_reply(
        raw,
        lambda: parse_submission(raw),
        forwarder=decision.forwarder,
        message_id=decision.message_id,
        in_reply_to=decision.message_id,
        via_button=False,
        config=config,
        store=store,
        sender=sender,
        sources=sources,
        now=now,
    )


def report_dedupe_key(reporter: str, raw: bytes) -> str:
    """One key per (reporter, reported email).

    Two employees reporting the same phishing email both get an answer; the
    same employee reporting it twice, or a crash between replying and
    removing the report from the queue, does not cause a second reply.
    """
    message_id = (header_value(message_from_bytes(raw), "Message-ID") or "").strip()
    original = message_id or "sha256:" + hashlib.sha256(raw).hexdigest()
    digest = hashlib.sha256(f"{reporter.lower()}\n{original}".encode("utf-8", "replace")).hexdigest()
    return f"button:{digest[:40]}"


def process_report(
    report: QueuedReport,
    *,
    config: ServiceConfig,
    store: Store,
    sender: MailSender,
    sources: Sources,
    now: datetime,
) -> str:
    """Handle one report from the Outlook button, like a forwarded email.

    The raw bytes are the reported email itself, with its original headers,
    so the analysis has the full headers (headers_unavailable stays false).
    """
    raw = report.raw
    if len(raw) > MAX_EMAIL_BYTES:
        store.record_rejected(now, "too_large", report.reporter, None)
        return "rejected:too_large"
    key = report_dedupe_key(report.reporter, raw)
    decision = check_report(report.reporter, key, config, store, now)
    if not decision.accepted:
        store.record_rejected(now, decision.reason, decision.forwarder, decision.message_id)
        return f"rejected:{decision.reason}"
    assert decision.forwarder is not None
    reporter = decision.forwarder
    return _analyze_and_reply(
        raw,
        lambda: Submission(
            forwarder=Address("", reporter), forward_type="report_button", original=parse_email(raw)
        ),
        forwarder=reporter,
        message_id=key,
        in_reply_to=None,
        via_button=True,
        config=config,
        store=store,
        sender=sender,
        sources=sources,
        now=now,
    )


def _analyze_and_reply(
    raw: bytes,
    build_submission: Callable[[], Submission],
    *,
    forwarder: str,
    message_id: str | None,
    in_reply_to: str | None,
    via_button: bool,
    config: ServiceConfig,
    store: Store,
    sender: MailSender,
    sources: Sources,
    now: datetime,
) -> str:
    reply_args = dict(
        reply_from=config.reply_from,
        to=forwarder,
        in_reply_to=in_reply_to,
        now=now,
        security_contact=config.security_contact,
    )
    try:
        submission = build_submission()
        analysis = analyze(submission.original, sources)
    except Exception:  # noqa: BLE001 - hostile input must never leave the employee without an answer
        log.exception("analysis failed for a submission from %s", forwarder)
        reply = compose_failure_reply(**reply_args)
        sender.send(reply)
        store.record_processed(
            now,
            status="failed",
            reason="analysis_error",
            forwarder=forwarder,
            message_id=message_id,
            raw=raw,
            forward_type="report_button" if via_button else None,
            reply_text=reply.get_body(("plain",)).get_content(),
        )
        return "failed:analysis_error"

    verdict = analysis.verdict
    original = submission.original
    reply = compose_verdict_reply(
        verdict=verdict, checked_subject=original.subject or "", via_button=via_button, **reply_args
    )
    sender.send(reply)
    store.record_processed(
        now,
        status="replied",
        reason="accepted",
        forwarder=forwarder,
        message_id=message_id,
        raw=raw,
        forward_type=submission.forward_type,
        verdict=verdict.level,
        rules=[r.rule for r in verdict.reasons],
        signals=[(s.name, s.severity) for r in analysis.results for s in r.signals],
        details={
            "verdict": asdict(verdict),
            "forward_type": submission.forward_type,
            "notes": submission.notes,
            "original": {
                "subject": original.subject,
                "from": to_dict(original.from_address) if original.from_address else None,
                "headers_unavailable": original.headers_unavailable,
            },
            "results": [asdict(r) for r in analysis.results],
        },
        subject=original.subject,
        claimed_sender=original.from_address.address if original.from_address else None,
        reply_text=reply.get_body(("plain",)).get_content(),
        caveats=[c.id for c in verdict.caveats],
    )
    return f"replied:{verdict.level}"


def poll_once(
    *,
    config: ServiceConfig,
    store: Store,
    open_mailbox: Callable[[], Mailbox],
    sender: MailSender,
    sources: Sources,
    reports: ReportQueue | None = None,
    now: Callable[[], datetime] = _utc_now,
) -> list[str]:
    """One pass: queued button reports, then the mailbox, then the retention purge.

    Reports go first, so a mailbox outage does not hold them up.
    """
    outcomes: list[str] = []
    if reports is not None:
        for report in reports.pending():
            try:
                outcome = process_report(
                    report, config=config, store=store, sender=sender, sources=sources, now=now()
                )
            except Exception:  # noqa: BLE001 - one bad report must not stop the loop
                log.exception("could not send the reply; report %s stays queued", report.id)
                outcomes.append("retry")
                continue
            reports.remove(report.id)
            log.info("report %s: %s", report.id, outcome)
            outcomes.append(outcome)

    mailbox = open_mailbox()
    try:
        for incoming in mailbox.fetch_new():
            try:
                outcome = process_message(
                    incoming, config=config, store=store, sender=sender, sources=sources, now=now()
                )
            except Exception:  # noqa: BLE001 - one bad message must not stop the loop
                log.exception("could not send the reply; message %s stays for the next poll", incoming.uid)
                outcomes.append("retry")
                continue
            mailbox.done(incoming.uid)
            log.info("message %s: %s", incoming.uid, outcome)
            outcomes.append(outcome)
    finally:
        mailbox.close()
    purged = store.purge_content(now(), config.raw_retention_days)
    if purged:
        log.info("retention: removed content of %d submission(s)", purged)
    return outcomes


def run_forever(
    *,
    config: ServiceConfig,
    store: Store,
    open_mailbox: Callable[[], Mailbox],
    sender: MailSender,
    sources: Sources,
    reports: ReportQueue | None = None,
    sleep: Callable[[float], None] = time.sleep,
) -> None:
    log.info("service started; polling every %d s", config.poll_seconds)
    while True:
        try:
            poll_once(
                config=config,
                store=store,
                open_mailbox=open_mailbox,
                sender=sender,
                sources=sources,
                reports=reports,
            )
        except Exception:  # noqa: BLE001 - IMAP down: log, wait, try again
            log.exception("poll failed")
        sleep(config.poll_seconds)
