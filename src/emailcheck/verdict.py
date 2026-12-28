"""Rule engine: signals from every analyzer in, one verdict out.

Three verdicts, never "safe":
- malicious: a combination of signs that has no innocent explanation.
- suspicious: at least one real warning sign, or several weak ones.
- no_suspicious_signs: nothing found. Not proof of safety: an email from a
  real but compromised account passes every check.

The rules are plain code, in this file, in order. Each rule names the
signals that made it fire, so every verdict can be explained. Severity
alone does not decide "malicious": a macro-enabled Word file is a high
signal, yet companies do send them; it is the combination (a macro file
from a sender that fails DMARC) that has no innocent explanation.

The language model never decides here. Its signals ("model_*") are inputs
like any other, and no rule needs them: every rule can fire on code
signals alone, so the verdict stands with the model off.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field
from typing import Literal

from emailcheck.signals import SEVERITY_ORDER, AnalyzerResult, Signal

Level = Literal["no_suspicious_signs", "suspicious", "malicious"]
LEVEL_ORDER: dict[str, int] = {"no_suspicious_signs": 0, "suspicious": 1, "malicious": 2}

# --- signal groups ------------------------------------------------------------

KNOWN_BAD = {"url_known_malicious", "attachment_known_malware"}

# A file made to look like something else.
DISGUISED_FILE = {
    "attachment_executable_content",  # a ".pdf" that is a Windows program
    "attachment_double_extension",  # invoice.pdf.exe
    "attachment_filename_bidi",  # invoice[RTL]fdp.exe
}

# Files that can run code or lead straight to a phishing page.
RISKY_FILE = {
    "attachment_executable",
    "attachment_archive_dangerous_entry",
    "attachment_disk_image",
    "attachment_onenote",
    "attachment_macro_office",
    "attachment_html",
    "pdf_javascript",
    "pdf_launch_action",
}

DECEPTIVE_LINK = {
    "link_text_mismatch",
    "url_userinfo",
    "url_ip_obfuscated",
    "url_mixed_scripts",
    "url_dangerous_scheme",
    "url_lookalike_homoglyph",
    "url_lookalike_typo",
    "url_lookalike_brand_in_subdomain",
}

# The sender is not who it claims to be, or does not exist.
SENDER_DECEPTION = {
    "dmarc_fail",
    "spf_fail",
    "sender_domain_nxdomain",
    "display_name_address_mismatch",
    "display_name_bidi_override",
}

# Replies go somewhere other than the sender.
REPLY_DIVERSION = {"reply_to_freemail", "reply_to_different_domain"}

CREDENTIAL_ASK = {"content_credential_request", "model_credential_request"}
MFA_ASK = {"content_mfa_code_request", "model_mfa_code_request"}
MONEY_ASK = {
    "content_payment_request",
    "model_payment_request",
    "model_bank_details_change",
    "model_gift_card_request",
}
URGENCY = {"content_urgency", "model_urgency", "content_threat", "model_threat"}
SECRECY = {"content_secrecy", "model_secrecy_request"}

# Facts about the sender domain's DNS setup. They say little about this
# email, so they count only as weak signs, whatever their severity.
DOMAIN_HYGIENE = {
    "spf_policy_permissive",
    "spf_policy_weak",
    "spf_record_missing",
    "spf_record_multiple",
    "dmarc_record_missing",
    "dmarc_policy_none",
}

WEAK_SIGNS_FOR_SUSPICIOUS = 3
MAX_LISTED_SIGNALS = 6


# --- evidence -----------------------------------------------------------------


class Evidence:
    """All signals of one email, searchable by name."""

    def __init__(self, results: Sequence[AnalyzerResult]) -> None:
        self.results = list(results)
        self.signals: list[Signal] = [s for r in results for s in r.signals]

    def any_of(self, names: Iterable[str]) -> list[Signal]:
        wanted = set(names)
        return [s for s in self.signals if s.name in wanted]

    def has(self, name: str) -> bool:
        return any(s.name == name for s in self.signals)

    def analyzer(self, name: str) -> AnalyzerResult | None:
        return next((r for r in self.results if r.analyzer == name), None)


@dataclass(frozen=True)
class Rule:
    id: str
    level: Level
    summary: str  # one line, for humans; the reply phase translates by id
    # Returns the signals that made the rule fire, or [] when it does not.
    test: Callable[[Evidence], list[Signal]]


def _all_present(*groups: list[Signal]) -> list[Signal]:
    """Signals of every group when each group is non-empty, else []."""
    if all(groups):
        return [s for group in groups for s in group]
    return []


# --- malicious rules ----------------------------------------------------------


def _known_bad(e: Evidence) -> list[Signal]:
    return e.any_of(KNOWN_BAD)


def _disguised_file(e: Evidence) -> list[Signal]:
    return e.any_of(DISGUISED_FILE)


def _hidden_ai_instructions(e: Evidence) -> list[Signal]:
    # Hiding text from the reader to instruct an AI has no innocent use.
    return e.any_of({"content_hidden_prompt_injection"})


def _credential_phishing(e: Evidence) -> list[Signal]:
    return _all_present(
        e.any_of(CREDENTIAL_ASK),
        e.any_of(DECEPTIVE_LINK | SENDER_DECEPTION | {"url_domain_new"}),
    )


def _mfa_code_theft(e: Evidence) -> list[Signal]:
    return _all_present(
        e.any_of(MFA_ASK),
        e.any_of(DECEPTIVE_LINK | SENDER_DECEPTION | REPLY_DIVERSION),
    )


def _payment_fraud_deception(e: Evidence) -> list[Signal]:
    return _all_present(e.any_of(MONEY_ASK), e.any_of(SENDER_DECEPTION | REPLY_DIVERSION))


def _payment_fraud_pressure(e: Evidence) -> list[Signal]:
    # Money + urgency + secrecy is the shape of CEO fraud, which often comes
    # from a real (free or compromised) mailbox and passes authentication.
    return _all_present(e.any_of(MONEY_ASK), e.any_of(URGENCY), e.any_of(SECRECY))


def _risky_file_deception(e: Evidence) -> list[Signal]:
    return _all_present(
        e.any_of(RISKY_FILE),
        e.any_of(SENDER_DECEPTION | {"attachment_encrypted_archive"}),
    )


def _deceptive_link_deception(e: Evidence) -> list[Signal]:
    return _all_present(e.any_of(DECEPTIVE_LINK), e.any_of(SENDER_DECEPTION))


def _many_strong_signs(e: Evidence) -> list[Signal]:
    # Three different high-severity tricks: one may be an accident, not three.
    strong = [s for s in e.signals if s.severity == "high" and s.name not in DOMAIN_HYGIENE]
    names = {s.name for s in strong}
    return strong if len(names) >= 3 else []


# --- suspicious rules -----------------------------------------------------------


def _strong_sign(e: Evidence) -> list[Signal]:
    return [s for s in e.signals if s.severity == "high" and s.name not in DOMAIN_HYGIENE]


def _warning_sign(e: Evidence) -> list[Signal]:
    return [s for s in e.signals if s.severity == "medium" and s.name not in DOMAIN_HYGIENE]


def _several_weak_signs(e: Evidence) -> list[Signal]:
    weak = [
        s
        for s in e.signals
        if s.severity == "low" or (s.name in DOMAIN_HYGIENE and s.severity != "info")
    ]
    return weak if len({s.name for s in weak}) >= WEAK_SIGNS_FOR_SUSPICIOUS else []


RULES: tuple[Rule, ...] = (
    Rule("known_bad", "malicious",
         "A link or file is listed as malicious by a threat-intelligence source.", _known_bad),
    Rule("disguised_file", "malicious",
         "An attachment is disguised as a different, harmless file type.", _disguised_file),
    Rule("hidden_ai_instructions", "malicious",
         "The email hides instructions meant to steer automated analysis.", _hidden_ai_instructions),
    Rule("credential_phishing", "malicious",
         "It asks for login details and the sender or links are deceptive.", _credential_phishing),
    Rule("mfa_code_theft", "malicious",
         "It asks for a verification code and the sender or links are deceptive.", _mfa_code_theft),
    Rule("payment_fraud", "malicious",
         "It asks for money and the sender is not who it claims to be.", _payment_fraud_deception),
    Rule("ceo_fraud_pattern", "malicious",
         "It asks for money urgently and asks to keep it secret.", _payment_fraud_pressure),
    Rule("risky_file_from_deceptive_sender", "malicious",
         "A risky attachment comes from a deceptive sender or is hidden from scanning.",
         _risky_file_deception),
    Rule("deceptive_link_from_deceptive_sender", "malicious",
         "Links are disguised and the sender is not who it claims to be.",
         _deceptive_link_deception),
    Rule("many_strong_signs", "malicious",
         "Three or more different strong warning signs.", _many_strong_signs),
    Rule("strong_sign", "suspicious", "A strong warning sign.", _strong_sign),
    Rule("warning_sign", "suspicious", "A warning sign.", _warning_sign),
    Rule("several_weak_signs", "suspicious", "Several weak warning signs.", _several_weak_signs),
)


# --- the verdict ----------------------------------------------------------------


@dataclass(frozen=True)
class Reason:
    rule: str
    level: Level
    summary: str
    signals: list[Signal]


@dataclass(frozen=True)
class Caveat:
    id: str  # stable, so the reply phase can translate it
    text: str


@dataclass
class Verdict:
    level: Level
    reasons: list[Reason] = field(default_factory=list)
    # What could not be checked, so the reader knows how far to trust this.
    caveats: list[Caveat] = field(default_factory=list)


NOT_PROOF_OF_SAFETY = Caveat(
    "not_proof_of_safety",
    "No check can prove an email is safe: a message from a real but "
    "compromised account passes every technical check.",
)


def _caveats(e: Evidence) -> list[Caveat]:
    caveats: list[Caveat] = []
    headers = e.analyzer("headers")
    if headers is None or headers.status == "not_analyzed":
        caveats.append(Caveat(
            "headers_not_checked",
            "The sender's headers could not be checked (the email was forwarded "
            "inline). Forwarding it as an attachment allows a full check.",
        ))
    for name in ("links", "attachments", "content"):
        result = e.analyzer(name)
        if result is None or result.status == "not_analyzed":
            caveats.append(Caveat(f"{name}_not_checked", f"The {name} were not analyzed."))
    if e.has("dns_lookup_failed"):
        caveats.append(Caveat(
            "dns_failed", "Some DNS lookups failed, so sender checks are incomplete."
        ))
    if e.has("model_refused") or e.has("model_unavailable"):
        caveats.append(Caveat(
            "model_unavailable",
            "The language model did not assess the content; code checks were used.",
        ))
    return caveats


def _strongest_first(signals: list[Signal]) -> list[Signal]:
    unique = list({s.name: s for s in signals}.values())
    return sorted(unique, key=lambda s: -SEVERITY_ORDER[s.severity])[:MAX_LISTED_SIGNALS]


def decide(results: Sequence[AnalyzerResult]) -> Verdict:
    """Apply every rule; the strongest level that fired is the verdict."""
    e = Evidence(results)
    fired = [
        Reason(rule.id, rule.level, rule.summary, _strongest_first(hits))
        for rule in RULES
        if (hits := rule.test(e))
    ]
    level: Level = max(
        (r.level for r in fired), key=LEVEL_ORDER.__getitem__, default="no_suspicious_signs"
    )
    # Explain the verdict with the rules at its own level, in rule order.
    reasons = [r for r in fired if r.level == level]
    caveats = _caveats(e)
    if level != "malicious":
        caveats.append(NOT_PROOF_OF_SAFETY)
    return Verdict(level=level, reasons=reasons, caveats=caveats)
