"""Links and domains analyzer. All intelligence sources are faked."""

from __future__ import annotations

from datetime import datetime, timezone

import pytest
from conftest import load_fixture
from fakes import FakeDomainAge, FakeReputation

from emailcheck import FoundUrl, parse_submission
from emailcheck.analyzers.links import LinksConfig, analyze_links
from emailcheck.models import ParsedEmail

NOW = datetime(2026, 12, 27, tzinfo=timezone.utc)
OLD = "2009-03-01"

CONFIG = LinksConfig(
    protected_domains=frozenset({"contoso-bank.example", "fabrikam.example", "bank-hadugma.example"}),
    extra_shorteners=frozenset({"short.example"}),
)

AGES = {
    "contoso-bank.example": OLD,
    "contoso.example": OLD,
    "mailer.example": OLD,
    "short.example": OLD,
    "c0ntoso-bank.example": "2026-12-24",  # 3 days old
    "evil-login.example": "2026-11-10",  # 47 days old
    "xn--cntoso-bank-rnj.example": "2026-12-20",
    "secure-login.example": None,  # registry has no record
    "contoso-bank-support.example": OLD,
    "contosso-bank.example": OLD,
    "bank-hadugma-verify.example": "2026-12-01",
    "prize-hadugma.example": None,
}

PHISH_URL = "http://c0ntoso-bank.example/verify?id=8842&s=1"


def run(name: str, reputation=(), ages=None, config=CONFIG):
    email = parse_submission(load_fixture(name)).original
    return analyze_links(
        email, domain_age=FakeDomainAge(ages or AGES), reputation=reputation, config=config, now=NOW
    )


def severities(result) -> dict[str, str]:
    return {s.name: s.severity for s in result.signals}


# --- fixtures ---------------------------------------------------------------


def test_clean_links_produce_no_signals():
    result = run("plain.eml")
    assert result.status == "analyzed"
    assert result.signals == []


def test_phishing_links():
    result = run("html_links.eml", reputation=[FakeReputation({PHISH_URL: "phishing"})])
    assert severities(result) == {
        "link_text_mismatch": "high",
        "url_shortener": "low",
        "form_in_email": "medium",
        "url_lookalike_homoglyph": "high",
        "url_domain_new": "high",
        "url_known_malicious": "high",
    }
    mismatch = result.get("link_text_mismatch").explanation
    assert mismatch == "A link shows www[.]contoso-bank[.]example but really leads to c0ntoso-bank[.]example."
    assert "registered only 3 days ago" in result.get("url_domain_new").explanation
    assert "FakeList lists hxxp://c0ntoso-bank[.]example/verify" in result.get("url_known_malicious").explanation


def test_url_tricks():
    result = run("link_tricks.eml")
    assert severities(result) == {
        "url_ip_host": "medium",
        "url_ip_obfuscated": "high",
        "url_userinfo": "high",
        "link_text_mismatch": "high",
        "url_mixed_scripts": "high",
        "url_lookalike_homoglyph": "high",
        "url_lookalike_brand_in_subdomain": "high",
        "url_lookalike_brand_in_name": "medium",
        "url_lookalike_typo": "high",
        "url_dangerous_scheme": "high",
        "url_domain_new": "high",
        "url_domain_recent": "medium",
    }
    assert "198[.]51[.]100[.]23" in result.get("url_ip_obfuscated").explanation
    assert "c\u043entoso-bank" in result.get("url_mixed_scripts").explanation


def test_inline_forward_links_are_still_analyzed():
    result = run("inline_forward.eml")
    assert result.status == "analyzed"
    assert "url_lookalike_homoglyph" in result.names()


def test_hebrew_email_brand_in_name():
    result = run("hebrew.eml")
    assert severities(result) == {"url_lookalike_brand_in_name": "medium", "url_domain_new": "high"}


def test_explanations_never_contain_clickable_urls():
    result = run("link_tricks.eml")
    for signal in result.signals:
        assert "http://" not in signal.explanation and "https://" not in signal.explanation
        assert ".example" not in signal.explanation.replace("[.]example", "")


# --- intelligence sources ---------------------------------------------------


def test_only_organizational_domains_are_looked_up():
    """A per-victim subdomain must never be sent to an outside service."""
    email = _email(["https://victim-8842.tracker.evil.example/x"])
    ages = FakeDomainAge({"evil.example": OLD})
    analyze_links(email, domain_age=ages, config=CONFIG, now=NOW)
    assert ages.queries == ["evil.example"]


def test_unknown_domain_age_is_not_a_signal():
    email = _email(["https://norecord.example/"])
    result = analyze_links(email, domain_age=FakeDomainAge({"norecord.example": None}), config=CONFIG, now=NOW)
    assert result.signals == []


def test_lookup_limits():
    urls = [f"https://d{i}.example/" for i in range(15)]
    ages = FakeDomainAge({f"d{i}.example": OLD for i in range(15)})
    reputation = FakeReputation({})
    config = LinksConfig(max_domain_lookups=10, max_reputation_lookups=5)
    result = analyze_links(_email(urls), domain_age=ages, reputation=[reputation], config=config, now=NOW)
    assert len(ages.queries) == 10
    assert len(reputation.queries) == 5
    assert "too_many_link_domains" in result.names()


def test_first_listing_source_wins():
    first = FakeReputation({"https://bad.example/": "malware_download"}, name="First")
    second = FakeReputation({"https://bad.example/": "phishing"}, name="Second")
    result = analyze_links(_email(["https://bad.example/"]), domain_age=FakeDomainAge({"bad.example": OLD}),
                           reputation=[first, second], now=NOW)
    assert "First lists" in result.get("url_known_malicious").explanation
    assert second.queries == []


def test_ip_links_skip_domain_lookups():
    ages = FakeDomainAge({})
    analyze_links(_email(["http://198.51.100.1/"]), domain_age=ages, now=NOW)
    assert ages.queries == []


# --- targeted cases ---------------------------------------------------------


@pytest.mark.parametrize(
    ("display", "href", "expected"),
    [
        ("www.contoso-bank.example", "https://www.contoso-bank.example/x", False),
        ("contoso-bank.example", "https://login.contoso-bank.example/", False),
        ("Click here", "https://evil.example/", False),
        ("https://contoso-bank.example", "https://evil.example/", True),
        ("Visit contoso-bank.example now", "https://evil.example/", True),
    ],
)
def test_link_text_mismatch(display, href, expected):
    email = _email([], [FoundUrl(href, "html_href", display)])
    result = analyze_links(email, domain_age=FakeDomainAge({"contoso-bank.example": OLD, "evil.example": OLD}), now=NOW)
    assert ("link_text_mismatch" in result.names()) is expected


def test_mailto_and_cid_links_are_ignored():
    email = _email(["mailto:help@evil.example", "cid:logo@x", "#top"])
    result = analyze_links(email, domain_age=FakeDomainAge({}), config=CONFIG, now=NOW)
    assert result.signals == []


def test_data_uri_link():
    result = analyze_links(_email(["data:text/html;base64,PGgxPkZha2U8L2gxPg=="]),
                           domain_age=FakeDomainAge({}), now=NOW)
    assert "url_dangerous_scheme" in result.names()


def _email(urls: list[str], found: list[FoundUrl] | None = None) -> ParsedEmail:
    return ParsedEmail(
        headers=[], from_address=None, reply_to=[], to=[], cc=[], subject=None, date=None,
        message_id=None, text_body="", html_body="",
        urls=(found or []) + [FoundUrl(u, "html_href") for u in urls], attachments=[],
    )
