"""Who may submit an email, and when. Runs before any analysis.

Every check here protects people other than the attacker:
- The "From" of a submission can be forged. If the allow-list trusted it
  alone, anyone could make the service mail its verdicts to an employee,
  as often as they like. So the forwarder's domain must also be
  authenticated (DMARC pass, or DKIM pass for the same organization) in an
  Authentication-Results header added by OUR mail server; one the sender
  wrote is ignored.
- Nothing rejected gets a reply. Replying to unknown or forged senders would
  turn the service into a spam relay (backscatter).
- Automatic mail (bounces, auto-replies, mailing lists) and our own replies
  are dropped, so two robots cannot reply to each other forever.
- A rate limit per sender and in total caps cost and reply volume.
- A Message-ID seen before is dropped, so a crash between replying and
  marking the message done does not send a second reply.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
from email.message import Message
from typing import Protocol

from emailcheck.analyzers.auth_results import select_trusted
from emailcheck.analyzers.domains import normalize, same_organization
from emailcheck.parser import header_value, parse_addresses
from emailcheck.service.config import ServiceConfig

_AUTOMATED_LOCALPARTS = frozenset({"mailer-daemon", "postmaster", "noreply", "no-reply", "donotreply"})


class SubmissionHistory(Protocol):
    def seen_message_id(self, message_id: str) -> bool: ...

    def count_accepted_since(self, since: datetime, forwarder: str | None = None) -> int: ...


@dataclass(frozen=True)
class GateDecision:
    accepted: bool
    reason: str  # short machine-friendly reason, stored for measurement
    forwarder: str | None = None
    message_id: str | None = None


def _drop(reason: str, forwarder: str | None = None, message_id: str | None = None) -> GateDecision:
    return GateDecision(False, reason, forwarder, message_id)


def _is_automated(msg: Message) -> str | None:
    auto = (header_value(msg, "Auto-Submitted") or "").strip().lower()
    if auto and auto != "no":
        return "auto_submitted"
    precedence = (header_value(msg, "Precedence") or "").strip().lower()
    if precedence in {"bulk", "list", "junk", "auto_reply"}:
        return "bulk_or_list"
    if header_value(msg, "List-Id") or header_value(msg, "List-Unsubscribe"):
        return "bulk_or_list"
    if (header_value(msg, "Return-Path") or "").strip() == "<>":
        return "bounce"
    if header_value(msg, "X-Autoreply") or header_value(msg, "X-Autorespond"):
        return "auto_submitted"
    return None


def is_allowed(address: str, allowed: frozenset[str]) -> bool:
    address = address.lower()
    domain = address.rpartition("@")[2]
    return address in allowed or f"@{domain}" in allowed


def sender_authenticated(msg: Message, domain: str, trusted_ids: frozenset[str]) -> bool:
    """Did our own mail server authenticate the forwarder's domain?"""
    auth, _ignored = select_trusted(msg.get_all("Authentication-Results") or [], trusted_ids)
    if auth is None:
        return False
    for result in auth.for_method("dmarc"):
        if result.result == "pass":
            header_from = normalize(result.properties.get("header.from", domain))
            if header_from == domain:
                return True
    for result in auth.for_method("dkim"):
        if result.result == "pass":
            signer = result.properties.get("header.d") or result.properties.get("header.i", "")
            signer = normalize(signer.rpartition("@")[2])
            if signer and same_organization(signer, domain):
                return True
    return False


def check_submission(
    msg: Message,
    config: ServiceConfig,
    history: SubmissionHistory,
    now: datetime,
) -> GateDecision:
    automated = _is_automated(msg)
    if automated:
        return _drop(automated)

    senders = parse_addresses(msg, "From")
    if len(senders) != 1 or not senders[0].address:
        return _drop("no_single_sender")
    forwarder = senders[0].address.lower()
    message_id = (header_value(msg, "Message-ID") or "").strip() or None

    if forwarder == config.reply_from:
        return _drop("own_address", forwarder, message_id)
    if forwarder.partition("@")[0] in _AUTOMATED_LOCALPARTS:
        return _drop("auto_submitted", forwarder, message_id)
    if not is_allowed(forwarder, config.allowed_senders):
        return _drop("sender_not_allowed", forwarder, message_id)
    if config.require_sender_auth and not sender_authenticated(
        msg, normalize(senders[0].domain or ""), config.trusted_authserv_ids
    ):
        return _drop("sender_not_authenticated", forwarder, message_id)
    return _duplicate_and_rate(forwarder, message_id, config, history, now)


def check_report(
    reporter: str,
    dedupe_key: str,
    config: ServiceConfig,
    history: SubmissionHistory,
    now: datetime,
) -> GateDecision:
    """The same rules for a report from the Outlook button.

    The reporter's identity was proven by an Entra ID token (report/token.py),
    so there is no Authentication-Results header to check here. Everything
    else is the mailbox path's rules: allow-list, duplicates, rate limits.
    The API checked the allow-list too; it is checked again in case
    ALLOWED_SENDERS changed while the report waited.
    """
    reporter = reporter.lower()
    if reporter == config.reply_from:
        return _drop("own_address", reporter, dedupe_key)
    if not is_allowed(reporter, config.allowed_senders):
        return _drop("sender_not_allowed", reporter, dedupe_key)
    return _duplicate_and_rate(reporter, dedupe_key, config, history, now)


def _duplicate_and_rate(
    forwarder: str,
    message_id: str | None,
    config: ServiceConfig,
    history: SubmissionHistory,
    now: datetime,
) -> GateDecision:
    if message_id and history.seen_message_id(message_id):
        return _drop("duplicate", forwarder, message_id)

    hour_ago = now - timedelta(hours=1)
    if history.count_accepted_since(hour_ago, forwarder) >= config.rate_limit_per_sender_per_hour:
        return _drop("rate_limited_sender", forwarder, message_id)
    if history.count_accepted_since(hour_ago) >= config.rate_limit_total_per_hour:
        return _drop("rate_limited_total", forwarder, message_id)

    return GateDecision(True, "accepted", forwarder, message_id)
