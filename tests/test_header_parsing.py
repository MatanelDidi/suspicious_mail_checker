"""Unit tests for Authentication-Results, Received and domain helpers."""

from __future__ import annotations

import dns.exception
import dns.resolver
import pytest

from emailcheck.analyzers.auth_results import parse_auth_results, select_trusted
from emailcheck.analyzers.domains import org_domain, parent_domains, same_organization
from emailcheck.analyzers.received import boundary_hop, parse_received
from emailcheck.intel.dnspython_resolver import DnsPythonResolver

# --- Authentication-Results -------------------------------------------------


def test_parse_auth_results_properties_and_version():
    ar = parse_auth_results(
        "mx.example.com 1; spf=pass (comment; with semicolon) smtp.mailfrom=a@b.example; "
        'dkim=fail reason="bad signature" header.d=b.example; dmarc=pass header.from=b.example'
    )
    assert ar.authserv_id == "mx.example.com"
    assert [(r.method, r.result) for r in ar.results] == [("spf", "pass"), ("dkim", "fail"), ("dmarc", "pass")]
    assert ar.results[0].properties["smtp.mailfrom"] == "a@b.example"
    assert ar.results[1].properties["header.d"] == "b.example"


def test_parse_auth_results_none():
    ar = parse_auth_results("mx.example.com; none")
    assert ar.results == ()


def test_select_trusted_counts_ignored():
    values = ["evil.example; spf=pass", "mx.example.com; spf=fail", "other.example; dkim=pass"]
    chosen, ignored = select_trusted(values, frozenset({"mx.example.com"}))
    assert chosen.results[0].result == "fail"
    assert ignored == 2


# --- Received ---------------------------------------------------------------


@pytest.mark.parametrize(
    ("value", "helo", "rdns", "ip", "by"),
    [
        ("from smtp.a.example (smtp.a.example [198.51.100.1]) by mx.b.example with ESMTP",
         "smtp.a.example", "smtp.a.example", "198.51.100.1", "mx.b.example"),
        ("from helo.example (unknown [203.0.113.9]) by mx.b.example",
         "helo.example", None, "203.0.113.9", "mx.b.example"),
        ("from mail-x.google.example (mail-x.google.example. [2001:db8::1]) by mx.b.example",
         "mail-x.google.example", "mail-x.google.example", "2001:db8::1", "mx.b.example"),
        ("from EXCH01.corp.example (192.0.2.4) by EXCH02.corp.example (192.0.2.5)",
         # Exchange records only the IP: there is no reverse DNS name.
         "exch01.corp.example", None, "192.0.2.4", "exch02.corp.example"),
        ("from [192.0.2.77] by mx.b.example", "192.0.2.77", None, "192.0.2.77", "mx.b.example"),
    ],
)
def test_parse_received_variants(value, helo, rdns, ip, by):
    hop = parse_received(value)
    assert (hop.helo, hop.reverse_dns, hop.ip, hop.by) == (helo, rdns, ip, by)


def test_boundary_hop_skips_internal_relays():
    hops = [
        "from mx.b.example (mx.b.example [10.0.0.2]) by store.b.example",
        "from ext.a.example (ext.a.example [198.51.100.1]) by mx.b.example",
        "from fake.example (fake.example [192.0.2.1]) by ext.a.example",
    ]
    hop = boundary_hop(hops, frozenset({"mx.b.example", "store.b.example"}))
    assert hop.reverse_dns == "ext.a.example"


# --- domains ----------------------------------------------------------------


@pytest.mark.parametrize(
    ("domain", "org"),
    [
        ("mail.contoso.example", "contoso.example"),
        ("contoso.example", "contoso.example"),
        ("secure.bank.co.il", "bank.co.il"),
        ("www.uni.ac.il", "uni.ac.il"),
        ("Mail.Example.COM.", "example.com"),
    ],
)
def test_org_domain(domain, org):
    assert org_domain(domain) == org


def test_same_organization():
    assert same_organization("a.contoso.example", "contoso.example")
    assert not same_organization("contoso.example", "c0ntoso.example")
    assert not same_organization("a.co.il", "b.co.il")
    assert not same_organization("", "x.example")


def test_parent_domains_stops_at_org_domain():
    assert parent_domains("a.b.bank.co.il") == ["a.b.bank.co.il", "b.bank.co.il", "bank.co.il"]


# --- dnspython adapter (no network: the resolver is stubbed) ----------------


class _Rdata:
    def __init__(self, *strings: bytes) -> None:
        self.strings = strings


@pytest.mark.parametrize(
    ("raised", "status"),
    [
        (dns.resolver.NXDOMAIN(), "nxdomain"),
        (dns.resolver.NoAnswer(), "no_records"),
        (dns.exception.Timeout(), "error"),
        (dns.resolver.NoNameservers(), "error"),
    ],
)
def test_dnspython_resolver_maps_errors(monkeypatch, raised, status):
    resolver = DnsPythonResolver(nameservers=["192.0.2.53"])

    def fake_resolve(name, rdtype):
        raise raised

    monkeypatch.setattr(resolver._resolver, "resolve", fake_resolve)
    assert resolver.txt("x.example").status == status


def test_dnspython_resolver_joins_split_txt_strings(monkeypatch):
    resolver = DnsPythonResolver(nameservers=["192.0.2.53"])
    monkeypatch.setattr(
        resolver._resolver, "resolve",
        lambda name, rdtype: [_Rdata(b"v=spf1 include:a.example ", b"-all"), _Rdata(b"other")],
    )
    answer = resolver.txt("x.example")
    assert answer.status == "ok"
    assert answer.records == ("v=spf1 include:a.example -all", "other")
