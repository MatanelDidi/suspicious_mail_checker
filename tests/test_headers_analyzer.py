"""Headers and authentication analyzer: fixtures with passing, failing and
missing authentication, plus targeted cases. DNS answers are faked."""

from __future__ import annotations

import pytest
from conftest import load_fixture
from fakes import FakeResolver

from emailcheck import parse_email, parse_submission
from emailcheck.analyzers.headers import HeaderAnalyzerConfig, analyze_headers

CONFIG = HeaderAnalyzerConfig(
    trusted_authserv_ids=frozenset({"mx.fabrikam.example"}),
    internal_hosts=frozenset({"mx.fabrikam.example"}),
)


def analyze_fixture(name: str, resolver: FakeResolver | None = None):
    resolver = resolver or FakeResolver.from_recordings()
    original = parse_submission(load_fixture(name)).original
    return analyze_headers(original, resolver, CONFIG)


def analyze_raw(headers: str, resolver_answers: dict | None = None, config=CONFIG):
    raw = (headers.strip("\n").replace("\n", "\r\n") + "\r\n\r\nbody\r\n").encode("utf-8")
    resolver = FakeResolver.from_recordings(resolver_answers)
    return analyze_headers(parse_email(raw), resolver, config)


def severities(result) -> dict[str, str]:
    return {s.name: s.severity for s in result.signals}


# --- the fixtures -----------------------------------------------------------


def test_passing_authentication():
    result = analyze_fixture("plain.eml")
    assert result.status == "analyzed"
    assert severities(result) == {"spf_pass": "info", "dkim_pass": "info", "dmarc_pass": "info"}


def test_failing_authentication():
    result = analyze_fixture("html_links.eml")
    assert severities(result) == {
        "spf_softfail": "medium",
        "dkim_none": "low",
        "dmarc_fail": "high",
        "dmarc_policy_none": "low",
        "reply_to_different_domain": "medium",
        "relay_unrelated_to_sender": "medium",
    }
    assert "c0ntoso-bank.example" in result.get("dmarc_fail").explanation
    assert "smtp.mailer.example [198.51.100.77]" in result.get("relay_unrelated_to_sender").explanation


def test_forward_as_attachment_analyzes_the_inner_email():
    assert severities(analyze_fixture("forward_attachment.eml")) == severities(
        analyze_fixture("html_links.eml")
    )


def test_missing_authentication():
    result = analyze_fixture("no_auth.eml")
    assert severities(result) == {
        "auth_results_missing": "low",
        "sender_domain_nxdomain": "high",
        "relay_no_reverse_dns": "low",
    }
    assert "203.0.113.9" in result.get("relay_no_reverse_dns").explanation


def test_passing_authentication_does_not_hide_a_lying_display_name():
    result = analyze_fixture("display_name_spoof.eml")
    assert severities(result) == {
        "spf_pass": "info",
        "dkim_pass": "info",
        "dmarc_pass": "info",
        "display_name_address_mismatch": "high",
        "spf_policy_permissive": "medium",
        "dmarc_policy_none": "low",
    }


@pytest.mark.parametrize("name", ["inline_forward.eml", "hebrew_inline_forward.eml"])
def test_inline_forward_is_not_analyzed(name):
    resolver = FakeResolver({})
    result = analyze_fixture(name, resolver)
    assert result.status == "not_analyzed"
    assert result.signals == []
    assert "attachment" in result.reason
    assert resolver.queries == [], "no guessing, not even DNS lookups"


def test_every_signal_has_one_line_explanation():
    for name in ("plain.eml", "html_links.eml", "no_auth.eml", "display_name_spoof.eml"):
        for signal in analyze_fixture(name).signals:
            assert signal.explanation and "\n" not in signal.explanation
            assert signal.severity in ("info", "low", "medium", "high")


# --- Authentication-Results trust -------------------------------------------

BASE = """
From: Dana Levi <dana@contoso.example>
Received: from mail.contoso.example (mail.contoso.example [192.0.2.10])
 by mx.fabrikam.example with ESMTPS id 1
"""


def test_topmost_trusted_header_wins_over_forged_one_below():
    result = analyze_raw(
        "Authentication-Results: mx.fabrikam.example; spf=fail smtp.mailfrom=contoso.example;"
        " dkim=none; dmarc=fail header.from=contoso.example\n"
        + BASE
        + "Authentication-Results: mx.fabrikam.example; spf=pass; dkim=pass; dmarc=pass\n"
    )
    assert {"spf_fail", "dmarc_fail"} <= result.names()
    assert "spf_pass" not in result.names()


def test_header_from_other_server_is_ignored():
    result = analyze_raw(
        BASE + "Authentication-Results: mx.attacker.example; spf=pass; dkim=pass; dmarc=pass\n"
    )
    assert severities(result)["auth_results_untrusted"] == "medium"
    assert "auth_results_missing" in result.names()
    assert "dmarc_pass" not in result.names()


def test_without_config_topmost_header_is_used():
    result = analyze_raw(
        BASE + "Authentication-Results: any.example; spf=pass; dkim=pass; dmarc=pass\n",
        config=HeaderAnalyzerConfig(),
    )
    assert {"spf_pass", "dkim_pass", "dmarc_pass"} <= result.names()


def test_gmail_style_header_with_comments():
    result = analyze_raw(
        BASE
        + "Authentication-Results: mx.fabrikam.example;\n"
        "       dkim=pass header.i=@contoso.example header.s=sel1 header.b=AbC1;\n"
        "       spf=pass (fabrikam: domain of dana@contoso.example designates 192.0.2.10 as "
        "permitted sender) smtp.mailfrom=dana@contoso.example;\n"
        "       dmarc=pass (p=REJECT sp=REJECT dis=NONE) header.from=contoso.example\n"
    )
    assert severities(result) == {"spf_pass": "info", "dkim_pass": "info", "dmarc_pass": "info"}
    assert "contoso.example" in result.get("spf_pass").explanation


def test_any_passing_dkim_signature_counts():
    result = analyze_raw(
        BASE + "Authentication-Results: mx.fabrikam.example; spf=pass; "
        "dkim=fail header.d=list.example; dkim=pass header.d=contoso.example; dmarc=pass\n"
    )
    assert "dkim_pass" in result.names() and "dkim_fail" not in result.names()


def test_method_missing_from_header():
    result = analyze_raw(BASE + "Authentication-Results: mx.fabrikam.example; spf=pass\n")
    assert {"dkim_not_reported", "dmarc_not_reported"} <= result.names()


def test_spf_hard_fail_is_high():
    result = analyze_raw(BASE + "Authentication-Results: mx.fabrikam.example; spf=fail; dkim=none; dmarc=none\n")
    assert severities(result)["spf_fail"] == "high"


# --- sender DNS -------------------------------------------------------------


def _from(domain: str) -> str:
    return f"From: x@{domain}\n"


def test_weak_and_multiple_spf_records():
    weak = analyze_raw(_from("weak.example"), {
        "weak.example": {"status": "ok", "records": ["v=spf1 mx"]},
        "_dmarc.weak.example": {"status": "ok", "records": ["v=DMARC1; p=quarantine"]},
    })
    assert "spf_policy_weak" in weak.names()
    assert "dmarc_policy_none" not in weak.names()

    multi = analyze_raw(_from("multi.example"), {
        "multi.example": {"status": "ok", "records": ["v=spf1 -all", "v=spf1 mx ~all"]},
        "_dmarc.multi.example": {"status": "ok", "records": ["v=DMARC1; p=reject"]},
    })
    assert "spf_record_multiple" in multi.names()


def test_no_spf_and_no_dmarc():
    result = analyze_raw(_from("bare.example"), {
        "bare.example": {"status": "no_records"},
        "_dmarc.bare.example": {"status": "nxdomain"},
    })
    assert {"spf_record_missing", "dmarc_record_missing"} <= result.names()


def test_dmarc_tree_walk_uses_subdomain_policy():
    resolver_answers = {
        "mail.walk.example": {"status": "no_records"},
        "_dmarc.mail.walk.example": {"status": "nxdomain"},
        "_dmarc.walk.example": {"status": "ok", "records": ["v=DMARC1; p=reject; sp=none"]},
    }
    result = analyze_raw(_from("mail.walk.example"), resolver_answers)
    assert result.get("dmarc_policy_none").explanation.startswith("walk.example")


def test_dns_errors_are_reported_not_guessed():
    result = analyze_raw(_from("flaky.example"), {
        "flaky.example": {"status": "error", "error": "Timeout"},
        "_dmarc.flaky.example": {"status": "error", "error": "Timeout"},
    })
    assert severities(result).get("dns_lookup_failed") == "info"
    assert not {"spf_record_missing", "dmarc_record_missing", "sender_domain_nxdomain"} & result.names()


# --- display name -----------------------------------------------------------


@pytest.mark.parametrize(
    ("from_header", "expected"),
    [
        ('"support@contoso.example" <x@evil.example>', "display_name_address_mismatch"),
        ('"contoso.example Support" <x@evil.example>', "display_name_domain_mismatch"),
        # Fullwidth letters, folded by NFKC: "ｃｏｎｔｏｓｏ.example"
        ('"\uff43\uff4f\uff4e\uff54\uff4f\uff53\uff4f.example" <x@evil.example>',
         "display_name_domain_mismatch"),
        ('"PAY\u200bPAL" <x@evil.example>', "display_name_invisible_chars"),
        ('"\u202eLAPYAP" <x@evil.example>', "display_name_bidi_override"),
    ],
)
def test_display_name_tricks(from_header, expected):
    result = analyze_raw(f"From: {from_header}\n", {"evil.example": {"status": "ok", "records": ["v=spf1 -all"]},
                                                     "_dmarc.evil.example": {"status": "ok", "records": ["v=DMARC1; p=reject"]}})
    assert expected in result.names()


def test_display_name_with_own_domain_is_fine():
    result = analyze_raw('From: "dana@contoso.example" <dana@mail.contoso.example>\n', {
        "mail.contoso.example": {"status": "ok", "records": ["v=spf1 -all"]},
        "_dmarc.mail.contoso.example": {"status": "nxdomain"},
    })
    assert not any(name.startswith("display_name") for name in result.names())


# --- Reply-To ---------------------------------------------------------------


def test_reply_to_free_mailbox():
    result = analyze_raw(BASE + "Reply-To: ceo.private@gmail.com\n")
    assert severities(result)["reply_to_freemail"] == "high"


def test_reply_to_same_organization():
    result = analyze_raw(BASE + "Reply-To: help@support.contoso.example\n")
    assert not {"reply_to_freemail", "reply_to_different_domain"} & result.names()


# --- relay path -------------------------------------------------------------


def test_relay_through_mail_service_with_spf_pass_is_low():
    result = analyze_raw(
        "From: news@contoso.example\n"
        "Received: from o1.esp.example (o1.esp.example [198.51.100.5]) by mx.fabrikam.example\n"
        "Authentication-Results: mx.fabrikam.example; spf=pass smtp.mailfrom=esp.example; "
        "dkim=pass header.d=esp.example; dmarc=fail header.from=contoso.example\n"
    )
    assert severities(result)["relay_unrelated_to_sender"] == "low"


def test_relay_ignored_when_dmarc_passes():
    result = analyze_raw(
        "From: news@contoso.example\n"
        "Received: from o1.esp.example (o1.esp.example [198.51.100.5]) by mx.fabrikam.example\n"
        "Authentication-Results: mx.fabrikam.example; spf=pass; dkim=pass header.d=contoso.example; dmarc=pass\n"
    )
    assert "relay_unrelated_to_sender" not in result.names()


def test_forged_received_below_ours_is_ignored():
    result = analyze_raw(
        "From: dana@contoso.example\n"
        "Received: from bad.host.example (bad.host.example [203.0.113.66]) by mx.fabrikam.example\n"
        "Received: from mail.contoso.example (mail.contoso.example [192.0.2.10]) by mail.contoso.example\n"
        "Authentication-Results: mx.fabrikam.example; spf=fail; dkim=none; dmarc=fail\n"
    )
    assert "bad.host.example" in result.get("relay_unrelated_to_sender").explanation


def test_no_received_headers():
    result = analyze_raw("From: dana@contoso.example\n")
    assert "received_missing" in result.names()
