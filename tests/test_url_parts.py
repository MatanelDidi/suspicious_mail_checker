"""URL splitting, look-alike detection and the stdlib intel adapters."""

from __future__ import annotations

import io
import json
import urllib.error
from datetime import datetime, timezone

import pytest

from emailcheck.analyzers.lookalike import damerau_levenshtein, find_lookalike, mixed_scripts, skeleton
from emailcheck.analyzers.url_parts import defang, split_url
from emailcheck.intel import rdap_domain_age, urlhaus
from emailcheck.intel.rdap_domain_age import RdapDomainAge, parse_rdap
from emailcheck.intel.urlhaus import UrlhausReputation, parse_urlhaus

# --- split_url --------------------------------------------------------------


@pytest.mark.parametrize(
    ("url", "host", "ip", "obfuscated"),
    [
        ("https://Login.Example.COM./a", "login.example.com", None, False),
        ("www.example.com/x", "www.example.com", None, False),
        ("//cdn.example.com/x.js", "cdn.example.com", None, False),
        ("http://198.51.100.23/", "198.51.100.23", "198.51.100.23", False),
        ("http://[2001:db8::1]:8080/", "2001:db8::1", "2001:db8::1", False),
        ("http://3325256727/", "3325256727", "198.51.100.23", True),
        ("http://0xC6.0x33.0x64.0x17/", "0xc6.0x33.0x64.0x17", "198.51.100.23", True),
        ("http://0306.063.0144.027/", "0306.063.0144.027", "198.51.100.23", True),
        ("http://198.51.25623/", "198.51.25623", "198.51.100.23", True),
    ],
)
def test_split_url_hosts_and_ips(url, host, ip, obfuscated):
    parts = split_url(url)
    assert (parts.host, parts.ip, parts.ip_obfuscated) == (host, ip, obfuscated)


def test_userinfo_trick():
    parts = split_url("https://contoso-bank.example@evil.example/login")
    assert parts.host == "evil.example"
    assert parts.userinfo == "contoso-bank.example"


def test_backslash_is_a_slash_like_in_browsers():
    parts = split_url("https://evil.example\\@contoso-bank.example/")
    assert parts.host == "evil.example"
    assert parts.userinfo is None


def test_punycode_is_decoded_for_display():
    parts = split_url("https://xn--cntoso-bank-rnj.example/")
    assert parts.host_unicode == "c\u043entoso-bank.example"


def test_non_web_schemes():
    assert split_url("javascript:alert(1)").scheme == "javascript"
    assert not split_url("mailto:a@b.example").is_web
    assert split_url("not a url").host == ""


def test_broken_ipv6_does_not_raise():
    assert split_url("http://[::1/").host == ""


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("http://evil.example/a.b?c=d.e", "hxxp://evil[.]example/a.b?c=d.e"),
        ("https://evil.example", "hxxps://evil[.]example"),
        ("evil.example", "evil[.]example"),
    ],
)
def test_defang(text, expected):
    assert defang(text) == expected


# --- look-alikes ------------------------------------------------------------

PROTECTED = frozenset({"contoso-bank.example", "fabrikam.co.il"})


@pytest.mark.parametrize(
    ("domain", "kind"),
    [
        ("c0ntoso-bank.example", "homoglyph"),
        ("c\u043entoso-bank.example", "homoglyph"),
        ("contoso-bank.net", "homoglyph"),  # same name, other TLD
        ("contoso-bank.example.net", "brand_in_subdomain"),  # org domain is example.net
        ("contoso-bnak.example", "typo"),
        ("contosobank.example", "homoglyph"),  # hyphen dropped
        ("fabrlkam.co.il", "homoglyph"),  # i -> l
        ("fabrikan.co.il", "typo"),
        ("fabrikam.co.il.login.example", "brand_in_subdomain"),
        ("contoso-bank-secure.example", "brand_in_name"),
        ("login.contoso-bank.example", None),  # the real thing
        ("totally-different.example", None),
    ],
)
def test_find_lookalike(domain, kind):
    match = find_lookalike(domain, PROTECTED)
    assert (match.kind if match else None) == kind


def test_skeleton_and_distance():
    assert skeleton("paypa1") == skeleton("paypal")
    assert skeleton("rnicrosoft") == skeleton("microsoft")
    assert damerau_levenshtein("contoso", "cnotoso") == 1
    assert damerau_levenshtein("contoso", "contoso") == 0


def test_mixed_scripts():
    assert mixed_scripts("c\u043entoso.example")
    assert not mixed_scripts("contoso.example")
    assert not mixed_scripts("\u05d1\u05e0\u05e7.example")  # all-Hebrew label is fine


# --- RDAP adapter (urlopen stubbed: no network) -----------------------------


class _Response(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def test_parse_rdap_registration_event():
    answer = parse_rdap({"events": [
        {"eventAction": "last changed", "eventDate": "2026-01-01T00:00:00Z"},
        {"eventAction": "registration", "eventDate": "2026-12-20T10:00:00Z"},
    ]})
    assert answer.status == "ok"
    assert answer.registered == datetime(2026, 12, 20, 10, tzinfo=timezone.utc)


def test_parse_rdap_without_registration():
    assert parse_rdap({"events": []}).status == "error"
    assert parse_rdap(["junk"]).status == "error"


def test_rdap_adapter_success_and_404(monkeypatch):
    calls = []

    def fake_urlopen(request, timeout):
        calls.append(request.full_url)
        if "missing" in request.full_url:
            raise urllib.error.HTTPError(request.full_url, 404, "Not Found", {}, None)
        body = {"events": [{"eventAction": "registration", "eventDate": "2020-05-05T00:00:00Z"}]}
        return _Response(json.dumps(body).encode())

    monkeypatch.setattr(rdap_domain_age.urllib.request, "urlopen", fake_urlopen)
    source = RdapDomainAge()
    assert source.registration_date("contoso.example").registered.year == 2020
    assert source.registration_date("missing.example").status == "not_found"
    assert calls[0] == "https://rdap.org/domain/contoso.example"


def test_rdap_adapter_network_error(monkeypatch):
    def fail(request, timeout):
        raise urllib.error.URLError("down")

    monkeypatch.setattr(rdap_domain_age.urllib.request, "urlopen", fail)
    assert RdapDomainAge().registration_date("x.example").status == "error"


# --- URLhaus adapter (urlopen stubbed: no network) --------------------------


def test_parse_urlhaus():
    assert parse_urlhaus({"query_status": "ok", "threat": "malware_download", "url_status": "online"}).detail == (
        "malware_download, online"
    )
    assert parse_urlhaus({"query_status": "no_results"}).status == "clean"
    assert parse_urlhaus({"query_status": "unknown_auth_key"}).status == "error"


def test_urlhaus_sends_auth_key_and_url(monkeypatch):
    seen = {}

    def fake_urlopen(request, timeout):
        seen["headers"] = dict(request.header_items())
        seen["body"] = request.data
        return _Response(b'{"query_status": "no_results"}')

    monkeypatch.setattr(urlhaus.urllib.request, "urlopen", fake_urlopen)
    answer = UrlhausReputation("test-key").check_url("https://evil.example/x?a=1")
    assert answer.status == "clean"
    assert seen["headers"]["Auth-key"] == "test-key"
    assert seen["body"] == b"url=https%3A%2F%2Fevil.example%2Fx%3Fa%3D1"


def test_urlhaus_requires_key():
    with pytest.raises(ValueError):
        UrlhausReputation("")
