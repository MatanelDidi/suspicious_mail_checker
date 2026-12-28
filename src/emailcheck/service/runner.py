"""The service loop: fetch, gate, analyze, reply, store, purge.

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

import logging
import time
from collections.abc import Callable
from dataclasses import asdict
from datetime import datetime, timezone

from emailcheck.forward import parse_submission
from emailcheck.models import to_dict
from emailcheck.parser import message_from_bytes
from emailcheck.pipeline import Sources, analyze
from emailcheck.service.config import ServiceConfig
from emailcheck.service.gate import check_submission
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
    """Handle one message. Returns what happened, for logs and tests.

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

    reply_args = dict(
        reply_from=config.reply_from,
        to=decision.forwarder,
        in_reply_to=decision.message_id,
        now=now,
        security_contact=config.security_contact,
    )
    try:
        submission = parse_submission(incoming.raw)
        analysis = analyze(submission.original, sources)
    except Exception:  # noqa: BLE001 - hostile input must never leave the employee without an answer
        log.exception("analysis failed for message from %s", decision.forwarder)
        reply = compose_failure_reply(**reply_args)
        sender.send(reply)
        store.record_processed(
            now,
            status="failed",
            reason="analysis_error",
            forwarder=decision.forwarder,
            message_id=decision.message_id,
            raw=incoming.raw,
            reply_text=reply.get_body(("plain",)).get_content(),
        )
        return "failed:analysis_error"

    verdict = analysis.verdict
    reply = compose_verdict_reply(
        verdict=verdict, checked_subject=submission.original.subject or "", **reply_args
    )
    sender.send(reply)
    original = submission.original
    store.record_processed(
        now,
        status="replied",
        reason="accepted",
        forwarder=decision.forwarder,
        message_id=decision.message_id,
        raw=incoming.raw,
        forward_type=submission.forward_type,
        verdict=verdict.level,
        rules=[r.rule for r in verdict.reasons],
        signals=[(s.name, s.severity) for r in analysis.results for s in r.signals],
        details={
            "verdict": asdict(verdict),
            "forward_type": submission.forward_type,
            "notes": submission.notes,
            "original": {
                "subject": submission.original.subject,
                "from": to_dict(submission.original.from_address)
                if submission.original.from_address
                else None,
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
    now: Callable[[], datetime] = _utc_now,
) -> list[str]:
    """One pass over the mailbox, then the retention purge."""
    outcomes: list[str] = []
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
    sleep: Callable[[float], None] = time.sleep,
) -> None:
    log.info("service started; polling every %d s", config.poll_seconds)
    while True:
        try:
            poll_once(
                config=config, store=store, open_mailbox=open_mailbox, sender=sender, sources=sources
            )
        except Exception:  # noqa: BLE001 - IMAP down: log, wait, try again
            log.exception("poll failed")
        sleep(config.poll_seconds)
