"""Rule engine: each rule alone, each combination's halves, every fixture."""

from __future__ import annotations

import pytest

from conftest import FIXTURE_NAMES, load_fixture
from emailcheck.analyzers.attachments import analyze_attachments
from emailcheck.analyzers.content import analyze_content
from emailcheck.analyzers.headers import HeaderAnalyzerConfig, analyze_headers
from emailcheck.analyzers.links import LinksConfig, analyze_links
from emailcheck.forward import parse_submission
from emailcheck.intel.content_model import ContentModelAnswer, parse_assessment
from emailcheck.intel.domain_age import NoDomainAge
from emailcheck.signals import AnalyzerResult, Signal
from emailcheck.verdict import (
    LEVEL_ORDER,
    NOT_PROOF_OF_SAFETY,
    RULES,
    SEVERITY_ORDER,
    decide,
)
from fakes import FakeContentModel, FakeResolver

# Severity of each signal name, as the analyzers emit it.
SEVERITY = {
    "url_known_malicious": "high",
    "attachment_known_malware": "high",
    "attachment_double_extension": "high",
    "attachment_executable_content": "high",
    "attachment_macro_office": "high",
    "attachment_encrypted_archive": "high",
    "content_hidden_prompt_injection": "high",
    "content_prompt_injection": "high",
    "content_credential_request": "medium",
    "content_mfa_code_request": "high",
    "content_payment_request": "medium",
    "content_urgency": "low",
    "content_secrecy": "medium",
    "content_gift_cards": "low",
    "model_bank_details_change": "high",
    "model_urgency": "medium",
    "model_secrecy_request": "medium",
    "link_text_mismatch": "high",
    "url_domain_new": "high",
    "url_shortener": "low",
    "dmarc_fail": "high",
    "dmarc_pass": "info",
    "reply_to_different_domain": "medium",
    "display_name_address_mismatch": "high",
    "sender_domain_nxdomain": "high",
    "spf_policy_permissive": "medium",
    "dmarc_policy_none": "low",
    "dmarc_record_missing": "low",
    "auth_results_missing": "low",
    "received_missing": "low",
    "dkim_none": "low",
    "url_punycode": "low",
    "pdf_auto_action": "low",
    "too_many_link_domains": "info",
    "dns_lookup_failed": "info",
    "model_refused": "info",
}


def results(*names: str, headers_analyzed: bool = True) -> list[AnalyzerResult]:
    """Results of all four analyzers holding the given signals."""
    by_analyzer: dict[str, list[Signal]] = {a: [] for a in ("headers", "links", "attachments", "content")}
    for name in names:
        if name.startswith(("url_", "link_", "too_many")):
            analyzer = "links"
        elif name.startswith(("attachment_", "pdf_")):
            analyzer = "attachments"
        elif name.startswith(("content_", "model_")):
            analyzer = "content"
        else:
            analyzer = "headers"
        by_analyzer[analyzer].append(Signal(name, SEVERITY[name], f"{name} explanation"))
    out = []
    for analyzer, signals in by_analyzer.items():
        if analyzer == "headers" and not headers_analyzed:
            assert not signals
            out.append(AnalyzerResult.not_analyzed("headers", "inline forward"))
        else:
            out.append(AnalyzerResult(analyzer, "analyzed", signals))
    return out


def rules_fired(*names: str) -> set[str]:
    verdict = decide(results(*names))
    return {r.rule for r in verdict.reasons}


# --- the three levels ---------------------------------------------------------


def test_nothing_found():
    verdict = decide(results())
    assert verdict.level == "no_suspicious_signs"
    assert verdict.reasons == []
    assert NOT_PROOF_OF_SAFETY in verdict.caveats


def test_there_is_no_safe_verdict():
    assert set(LEVEL_ORDER) == {"no_suspicious_signs", "suspicious", "malicious"}
    assert {rule.level for rule in RULES} <= set(LEVEL_ORDER)


def test_info_signals_never_count():
    assert decide(results("dmarc_pass", "too_many_link_domains")).level == "no_suspicious_signs"


def test_rule_ids_are_unique():
    ids = [rule.id for rule in RULES]
    assert len(ids) == len(set(ids))


# --- malicious rules: each fires, and each half alone does not ----------------


@pytest.mark.parametrize(
    "names, rule",
    [
        (["url_known_malicious"], "known_bad"),
        (["attachment_known_malware"], "known_bad"),
        (["attachment_double_extension"], "disguised_file"),
        (["content_hidden_prompt_injection"], "hidden_ai_instructions"),
        (["content_credential_request", "link_text_mismatch"], "credential_phishing"),
        (["content_credential_request", "url_domain_new"], "credential_phishing"),
        (["content_credential_request", "dmarc_fail"], "credential_phishing"),
        (["content_mfa_code_request", "reply_to_different_domain"], "mfa_code_theft"),
        (["content_payment_request", "display_name_address_mismatch"], "payment_fraud"),
        (["model_bank_details_change", "reply_to_different_domain"], "payment_fraud"),
        (["content_payment_request", "content_urgency", "content_secrecy"], "ceo_fraud_pattern"),
        (["model_bank_details_change", "model_urgency", "model_secrecy_request"], "ceo_fraud_pattern"),
        (["attachment_macro_office", "dmarc_fail"], "risky_file_from_deceptive_sender"),
        (["attachment_macro_office", "attachment_encrypted_archive"], "risky_file_from_deceptive_sender"),
        (["link_text_mismatch", "sender_domain_nxdomain"], "deceptive_link_from_deceptive_sender"),
        (
            ["attachment_macro_office", "link_text_mismatch", "content_prompt_injection"],
            "many_strong_signs",
        ),
    ],
)
def test_malicious_rule_fires(names, rule):
    verdict = decide(results(*names))
    assert verdict.level == "malicious"
    assert rule in {r.rule for r in verdict.reasons}


@pytest.mark.parametrize(
    "names",
    [
        ["content_credential_request"],  # asks for a login, nothing deceptive
        ["link_text_mismatch"],  # odd link, sender fine
        ["dmarc_fail"],  # failed authentication, nothing asked
        ["attachment_macro_office"],  # companies do send macro files
        ["content_payment_request", "content_urgency"],  # an urgent invoice, no secrecy
        ["content_payment_request", "content_secrecy"],  # confidential payment, no rush
        ["content_mfa_code_request"],  # no deception found
        ["content_prompt_injection"],  # visible: might be an article about AI
        ["display_name_address_mismatch"],  # odd display name, nothing asked
    ],
)
def test_half_a_combination_is_only_suspicious(names):
    assert decide(results(*names)).level == "suspicious"


# --- suspicious rules ---------------------------------------------------------


def test_one_medium_sign_is_suspicious():
    assert rules_fired("reply_to_different_domain") == {"warning_sign"}


def test_domain_hygiene_alone_is_not_suspicious():
    # A sender domain with "+all" SPF says little about this one email.
    assert decide(results("spf_policy_permissive")).level == "no_suspicious_signs"
    assert decide(results("spf_policy_permissive", "dmarc_policy_none")).level == "no_suspicious_signs"


def test_two_weak_signs_are_not_enough_but_three_are():
    assert decide(results("auth_results_missing", "received_missing")).level == "no_suspicious_signs"
    verdict = decide(results("auth_results_missing", "received_missing", "url_shortener"))
    assert verdict.level == "suspicious"
    assert {r.rule for r in verdict.reasons} == {"several_weak_signs"}


def test_hygiene_counts_toward_weak_signs():
    assert decide(results("spf_policy_permissive", "dkim_none", "url_punycode")).level == "suspicious"


# --- reasons and caveats ------------------------------------------------------


def test_reasons_are_only_at_the_verdict_level():
    verdict = decide(results("url_known_malicious", "reply_to_different_domain"))
    assert verdict.level == "malicious"
    assert all(r.level == "malicious" for r in verdict.reasons)
    assert NOT_PROOF_OF_SAFETY not in verdict.caveats


def test_reasons_list_supporting_signals_strongest_first():
    verdict = decide(results("content_credential_request", "link_text_mismatch", "content_urgency"))
    [reason] = [r for r in verdict.reasons if r.rule == "credential_phishing"]
    assert [s.name for s in reason.signals] == ["link_text_mismatch", "content_credential_request"]
    severities = [SEVERITY_ORDER[s.severity] for s in reason.signals]
    assert severities == sorted(severities, reverse=True)


def test_caveat_when_headers_were_not_checked():
    verdict = decide(results("content_urgency", headers_analyzed=False))
    assert any("forwarded inline" in c for c in verdict.caveats)


def test_caveats_for_failed_lookups_and_model():
    verdict = decide(results("dns_lookup_failed", "model_refused"))
    text = " ".join(verdict.caveats)
    assert "DNS lookups failed" in text
    assert "language model" in text


def test_missing_analyzer_is_a_caveat():
    verdict = decide([AnalyzerResult("headers", "analyzed", [])])
    assert any("links were not analyzed" in c for c in verdict.caveats)


# --- the whole pipeline, every fixture ----------------------------------------

EXPECTED = {
    "plain.eml": ("no_suspicious_signs", set()),
    "attachment.eml": ("suspicious", {"strong_sign"}),
    "display_name_spoof.eml": ("suspicious", {"strong_sign"}),
    "no_auth.eml": ("suspicious", {"strong_sign"}),
    "hebrew.eml": ("suspicious", {"warning_sign"}),
    "hebrew_inline_forward.eml": ("suspicious", {"warning_sign"}),
    "inline_forward.eml": ("suspicious", {"strong_sign"}),
    "html_links.eml": ("malicious", {"deceptive_link_from_deceptive_sender"}),
    "forward_attachment.eml": ("malicious", {"deceptive_link_from_deceptive_sender"}),
    "link_tricks.eml": ("malicious", {"many_strong_signs"}),
    "malware_attachments.eml": ("malicious", {"disguised_file"}),
    "ceo_fraud_he.eml": ("malicious", {"ceo_fraud_pattern"}),
    "prompt_injection.eml": ("malicious", {"hidden_ai_instructions"}),
}


def pipeline(name: str, model=None):
    email = parse_submission(load_fixture(name)).original
    config = HeaderAnalyzerConfig(
        trusted_authserv_ids=frozenset({"mx.fabrikam.example"}),
        internal_hosts=frozenset({"mx.fabrikam.example"}),
    )
    return decide(
        [
            analyze_headers(email, FakeResolver.from_recordings(), config),
            analyze_links(
                email,
                domain_age=NoDomainAge(),
                reputation=[],
                config=LinksConfig(protected_domains=frozenset({"contoso-bank.example"})),
            ),
            analyze_attachments(email, reputation=[]),
            analyze_content(email, model=model),
        ]
    )


def test_every_fixture_has_an_expectation():
    assert set(EXPECTED) == set(FIXTURE_NAMES)


@pytest.mark.parametrize("name", sorted(EXPECTED))
def test_fixture_verdict(name, sandbox):
    level, must_fire = EXPECTED[name]
    verdict = pipeline(name)
    assert verdict.level == level
    assert must_fire <= {r.rule for r in verdict.reasons}


@pytest.mark.parametrize("name", sorted(EXPECTED))
def test_model_saying_nothing_never_lowers_a_verdict(name):
    # A prompt-injected model that reports nothing changes no verdict.
    silent = ContentModelAnswer(
        "ok",
        assessment=parse_assessment(
            {
                "requested_actions": [],
                "urgency": "none",
                "threatens_consequences": False,
                "asks_for_secrecy": False,
                "claimed_sender_role": "none",
                "addresses_automated_analysis": False,
            }
        ),
    )
    assert pipeline(name, model=FakeContentModel(silent)).level == EXPECTED[name][0]
