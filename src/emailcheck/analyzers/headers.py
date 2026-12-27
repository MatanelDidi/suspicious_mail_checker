"""Headers and authentication analyzer.

Checks:
1. SPF / DKIM / DMARC outcomes from a TRUSTED Authentication-Results header.
2. The sender domain's own SPF and DMARC records in DNS (is it spoofable?
   does it even exist?).
3. Display name tricks: another address or domain in the name, hidden
   Unicode (bidi overrides, zero-width characters).
4. Reply-To pointing to a different organization or a free mailbox.
5. The relay that handed us the email has nothing to do with the sender.

If the original headers are not available (inline forward), nothing is
checked: the result says "not_analyzed" instead of guessing.
"""

from __future__ import annotations

import os
import re
import unicodedata
from dataclasses import dataclass

from emailcheck.analyzers.auth_results import AuthResults, select_trusted
from emailcheck.analyzers.domains import is_freemail, normalize, parent_domains, same_organization
from emailcheck.analyzers.received import boundary_hop
from emailcheck.intel.dns import DnsResolver
from emailcheck.models import ParsedEmail
from emailcheck.signals import AnalyzerResult, Severity, Signal

ANALYZER = "headers"


@dataclass(frozen=True)
class HeaderAnalyzerConfig:
    # authserv-ids of our receiving servers (first token of the
    # Authentication-Results headers they add). Empty: trust the topmost.
    trusted_authserv_ids: frozenset[str] = frozenset()
    # Hostnames of our own mail servers, as they appear in "by ..." of
    # Received headers. Empty: use the topmost Received header.
    internal_hosts: frozenset[str] = frozenset()

    @classmethod
    def from_env(cls) -> HeaderAnalyzerConfig:
        def split(name: str) -> frozenset[str]:
            raw = os.environ.get(name, "")
            return frozenset(x.strip().lower() for x in raw.split(",") if x.strip())

        return cls(split("TRUSTED_AUTHSERV_IDS"), split("INTERNAL_MAIL_HOSTS"))


def analyze_headers(
    email: ParsedEmail,
    resolver: DnsResolver,
    config: HeaderAnalyzerConfig = HeaderAnalyzerConfig(),
) -> AnalyzerResult:
    if email.headers_unavailable:
        return AnalyzerResult.not_analyzed(
            ANALYZER,
            "The email was forwarded inline, so its original headers are gone. "
            "Forward it as an attachment to check sender authentication.",
        )

    signals: list[Signal] = []
    from_domain = normalize(email.from_address.domain) if email.from_address else ""
    if not from_domain:
        signals.append(Signal("from_missing", "medium", "The email has no valid sender address."))

    auth = _check_authentication(email, config, signals)
    if from_domain:
        _check_sender_dns(from_domain, resolver, signals)
        _check_display_name(email, from_domain, signals)
        _check_reply_to(email, from_domain, signals)
        _check_relay(email, from_domain, auth, config, signals)
    else:
        _check_display_name(email, from_domain, signals)

    return AnalyzerResult(analyzer=ANALYZER, status="analyzed", signals=signals)


# --- 1. Authentication-Results ----------------------------------------------

_AUTH_SEVERITY: dict[str, dict[str, Severity]] = {
    "spf": {"pass": "info", "fail": "high", "softfail": "medium", "neutral": "low",
            "none": "low", "temperror": "low", "permerror": "low"},
    "dkim": {"pass": "info", "fail": "medium", "none": "low", "neutral": "low",
             "policy": "low", "temperror": "low", "permerror": "low"},
    "dmarc": {"pass": "info", "fail": "high", "none": "low", "temperror": "low",
              "permerror": "low"},
}

_AUTH_EXPLANATIONS = {
    ("spf", "pass"): "SPF passed: {domain} authorizes the server that sent this email.",
    ("spf", "fail"): "SPF failed: {domain} says the sending server is NOT allowed to send its mail.",
    ("spf", "softfail"): "SPF soft-failed: {domain} does not list the sending server as allowed.",
    ("dkim", "pass"): "DKIM passed: the email carries a valid signature from {domain}.",
    ("dkim", "fail"): "DKIM failed: the signature from {domain} does not match; the email may have been altered.",
    ("dkim", "none"): "DKIM: the email is not digitally signed.",
    ("dmarc", "pass"): "DMARC passed: the sender address {domain} is authenticated.",
    ("dmarc", "fail"): "DMARC failed: the sender address {domain} is not authenticated; this is typical of spoofing.",
    ("dmarc", "none"): "DMARC: the sender domain publishes no DMARC policy.",
}

# Property that names the domain each method checked.
_DOMAIN_PROPERTY = {"spf": ("smtp.mailfrom", "smtp.helo"), "dkim": ("header.d", "header.i"),
                    "dmarc": ("header.from",)}


def _method_domain(method: str, properties: dict[str, str]) -> str:
    for key in _DOMAIN_PROPERTY.get(method, ()):
        if properties.get(key):
            value = properties[key]
            return value.rpartition("@")[2] or value
    return "the sender domain"


def _check_authentication(
    email: ParsedEmail, config: HeaderAnalyzerConfig, signals: list[Signal]
) -> AuthResults | None:
    values = email.header_values("Authentication-Results")
    auth, ignored = select_trusted(values, config.trusted_authserv_ids)

    if ignored:
        signals.append(Signal(
            "auth_results_untrusted", "medium",
            f"{ignored} Authentication-Results header(s) were not added by our mail servers "
            "and were ignored; the sender may have planted them.",
        ))
    if auth is None:
        signals.append(Signal(
            "auth_results_missing", "low",
            "No trusted authentication results (SPF/DKIM/DMARC) were found, so the sender "
            "could not be verified.",
        ))
        return None

    for method, severities in _AUTH_SEVERITY.items():
        results = auth.for_method(method)
        if not results:
            signals.append(Signal(f"{method}_not_reported", "low",
                                  f"Our mail server reported no {method.upper()} result."))
            continue
        # Several DKIM signatures: one valid signature is enough.
        chosen = next((r for r in results if r.result == "pass"), results[0])
        severity = severities.get(chosen.result, "low")
        domain = _method_domain(method, chosen.properties)
        template = _AUTH_EXPLANATIONS.get(
            (method, chosen.result),
            f"{method.upper()} result is '{chosen.result}' for {{domain}}.",
        )
        signals.append(Signal(f"{method}_{chosen.result}", severity, template.format(domain=domain)))
    return auth


# --- 2. Sender domain DNS ---------------------------------------------------

_SPF_ALL_RE = re.compile(r"(?:^|\s)([+\-~?]?)all(?:\s|$)", re.IGNORECASE)


def _is_spf(record: str) -> bool:
    return record.lower() == "v=spf1" or record.lower().startswith("v=spf1 ")


def _dmarc_tags(record: str) -> dict[str, str]:
    tags = {}
    for part in record.split(";"):
        key, sep, value = part.partition("=")
        if sep:
            tags[key.strip().lower()] = value.strip().lower()
    return tags


def _check_sender_dns(domain: str, resolver: DnsResolver, signals: list[Signal]) -> None:
    answer = resolver.txt(domain)
    if answer.status == "nxdomain":
        signals.append(Signal(
            "sender_domain_nxdomain", "high",
            f"The sender domain {domain} does not exist in DNS; no real organization sends from it.",
        ))
        return  # SPF and DMARC lookups would say nothing more
    if answer.status == "error":
        signals.append(Signal("dns_lookup_failed", "info",
                              f"Could not look up DNS records for {domain} ({answer.error})."))
    else:
        _check_spf_record(domain, [r for r in answer.records if _is_spf(r)], signals)
    _check_dmarc_record(domain, resolver, signals)


def _check_spf_record(domain: str, spf: list[str], signals: list[Signal]) -> None:
    if not spf:
        signals.append(Signal(
            "spf_record_missing", "low",
            f"{domain} publishes no SPF record, so anyone can send email claiming to be from it.",
        ))
        return
    if len(spf) > 1:
        signals.append(Signal(
            "spf_record_multiple", "low",
            f"{domain} publishes {len(spf)} SPF records; this is invalid and SPF checks will error.",
        ))
        return
    match = _SPF_ALL_RE.search(spf[0])
    qualifier = match.group(1) if match else None
    if qualifier in ("+", ""):
        signals.append(Signal(
            "spf_policy_permissive", "medium",
            f"{domain}'s SPF record ends in '+all': it allows ANY server to send as {domain}.",
        ))
    elif qualifier in ("?", None) and "redirect=" not in spf[0].lower():
        signals.append(Signal(
            "spf_policy_weak", "low",
            f"{domain}'s SPF record does not reject unlisted servers (no '-all' or '~all').",
        ))


def _check_dmarc_record(domain: str, resolver: DnsResolver, signals: list[Signal]) -> None:
    # Tree walk: _dmarc.sub.example.com, then _dmarc.example.com.
    for index, candidate in enumerate(parent_domains(domain)):
        answer = resolver.txt(f"_dmarc.{candidate}")
        if answer.status == "error":
            signals.append(Signal("dns_lookup_failed", "info",
                                  f"Could not look up the DMARC record of {candidate} ({answer.error})."))
            return
        records = [r for r in answer.records if r.lower().startswith("v=dmarc1")]
        if len(records) != 1:
            continue
        tags = _dmarc_tags(records[0])
        policy = tags.get("sp") if index > 0 and "sp" in tags else tags.get("p", "none")
        if policy == "none":
            signals.append(Signal(
                "dmarc_policy_none", "low",
                f"{candidate}'s DMARC policy is 'none': email that fails authentication is still delivered.",
            ))
        return
    signals.append(Signal(
        "dmarc_record_missing", "low",
        f"{domain} publishes no DMARC policy, so receivers are not told to block spoofed email.",
    ))


# --- 3. Display name --------------------------------------------------------

_BIDI_CONTROLS = re.compile("[\u202a-\u202e\u2066-\u2069]")
_INVISIBLE = re.compile("[\u200b-\u200d\u2060\ufeff\u00ad]")
_EMAIL_IN_TEXT = re.compile(r"[\w.+-]+@([\w-]+(?:\.[\w-]+)+)")
_DOMAIN_IN_TEXT = re.compile(r"\b((?:[a-z0-9-]+\.)+[a-z]{2,})\b", re.IGNORECASE)


def _check_display_name(email: ParsedEmail, from_domain: str, signals: list[Signal]) -> None:
    if not email.from_address or not email.from_address.display_name:
        return
    raw_name = email.from_address.display_name

    if _BIDI_CONTROLS.search(raw_name):
        signals.append(Signal(
            "display_name_bidi_override", "high",
            "The sender name contains hidden text-direction characters that make it display "
            "differently from what it really says.",
        ))
    if _INVISIBLE.search(raw_name):
        signals.append(Signal(
            "display_name_invisible_chars", "medium",
            "The sender name contains invisible characters, often used to dodge filters.",
        ))

    # NFKC folds look-alike forms such as fullwidth letters back to ASCII.
    name = unicodedata.normalize("NFKC", _INVISIBLE.sub("", _BIDI_CONTROLS.sub("", raw_name)))
    actual = email.from_address.address

    address_domains = [normalize(d) for d in _EMAIL_IN_TEXT.findall(name)]
    for shown in address_domains:
        if not same_organization(shown, from_domain):
            signals.append(Signal(
                "display_name_address_mismatch", "high",
                f"The sender name shows an address at {shown}, but the email really came from {actual}.",
            ))
            return
    name_without_addresses = _EMAIL_IN_TEXT.sub(" ", name)
    for shown in _DOMAIN_IN_TEXT.findall(name_without_addresses):
        if not same_organization(shown, from_domain):
            signals.append(Signal(
                "display_name_domain_mismatch", "medium",
                f"The sender name mentions {normalize(shown)}, but the email really came from {actual}.",
            ))
            return


# --- 4. Reply-To ------------------------------------------------------------


def _check_reply_to(email: ParsedEmail, from_domain: str, signals: list[Signal]) -> None:
    for reply_to in email.reply_to:
        reply_domain = normalize(reply_to.domain)
        if not reply_domain or same_organization(reply_domain, from_domain):
            continue
        if is_freemail(reply_domain) and not is_freemail(from_domain):
            signals.append(Signal(
                "reply_to_freemail", "high",
                f"Replies go to a free mailbox ({reply_to.address}), not to {from_domain}.",
            ))
        else:
            signals.append(Signal(
                "reply_to_different_domain", "medium",
                f"Replies go to {reply_to.address}, a different domain from the sender ({from_domain}).",
            ))
        return


# --- 5. Relay path ----------------------------------------------------------


def _check_relay(
    email: ParsedEmail,
    from_domain: str,
    auth: AuthResults | None,
    config: HeaderAnalyzerConfig,
    signals: list[Signal],
) -> None:
    received = email.header_values("Received")
    if not received:
        signals.append(Signal(
            "received_missing", "low",
            "The email has no delivery path (Received headers), so where it came from is unknown.",
        ))
        return
    hop = boundary_hop(received, config.internal_hosts)
    if hop is None:
        signals.append(Signal(
            "relay_unknown", "low",
            "Could not find where the email entered our mail system.",
        ))
        return
    if hop.reverse_dns is None:
        signals.append(Signal(
            "relay_no_reverse_dns", "low",
            f"The server that delivered the email ({hop.ip or hop.helo or 'unknown'}) has no "
            "reverse DNS name, which is common for compromised or throwaway machines.",
        ))
        return

    # When DMARC passed, the domain authenticated itself; sending through a
    # mail service (another domain's servers) is then normal.
    dmarc = auth.for_method("dmarc") if auth else []
    if any(r.result == "pass" for r in dmarc):
        return
    if same_organization(hop.reverse_dns, from_domain):
        return
    spf_passed = auth is not None and any(r.result == "pass" for r in auth.for_method("spf"))
    signals.append(Signal(
        "relay_unrelated_to_sender", "low" if spf_passed else "medium",
        f"The email claims to be from {from_domain} but was delivered by {hop.reverse_dns}"
        f"{f' [{hop.ip}]' if hop.ip else ''}, a server unrelated to it.",
    ))
