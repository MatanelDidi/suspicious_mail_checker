"""Links and domains analyzer.

Never opens a link. Checks, from the URL strings alone:
1. Link text that shows one address while the link goes to another.
2. Deceptive URL structure: IP hosts (plain or obfuscated), "user@host"
   tricks, javascript:/data: links, punycode and mixed-script domains.
3. Look-alikes of protected domains (homoglyphs, typos, the brand used as
   a subdomain or inside a longer name).
4. URL shorteners and forms embedded in the email.
Then, through swappable intelligence sources (never the site itself):
5. Domain age, from the registry (RDAP).
6. URL reputation lists.

Explanations show URLs and domains defanged ("hxxp://evil[.]example"), so
a report can never turn into a clickable malicious link.
"""

from __future__ import annotations

import os
import re
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone

from emailcheck.analyzers.domains import normalize, org_domain, same_organization
from emailcheck.analyzers.lookalike import find_lookalike, mixed_scripts
from emailcheck.analyzers.url_parts import DANGEROUS_SCHEMES, UrlParts, defang, split_url
from emailcheck.intel.domain_age import DomainAgeSource
from emailcheck.intel.reputation import UrlReputationSource
from emailcheck.models import FoundUrl, ParsedEmail
from emailcheck.signals import AnalyzerResult, Signal

ANALYZER = "links"

SHORTENERS = frozenset(
    {
        "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rebrand.ly",
        "cutt.ly", "shorturl.at", "tiny.cc", "rb.gy", "t.ly", "s.id", "bl.ink", "short.io",
        "lnkd.in", "tiny.one", "v.gd", "qrco.de",
    }
)

_SHOWN_DOMAIN_RE = re.compile(r"(?:https?://)?((?:[\w-]+\.)+[a-z]{2,})\b", re.IGNORECASE)


@dataclass(frozen=True)
class LinksConfig:
    # Domains attackers are likely to imitate: our own, our banks, our
    # suppliers. Look-alikes of these are reported.
    protected_domains: frozenset[str] = frozenset()
    extra_shorteners: frozenset[str] = frozenset()
    new_domain_days: int = 30
    recent_domain_days: int = 90
    # Limits, so one email with 1000 links cannot flood external services.
    max_domain_lookups: int = 10
    max_reputation_lookups: int = 20

    @classmethod
    def from_env(cls) -> LinksConfig:
        raw = os.environ.get("PROTECTED_DOMAINS", "")
        return cls(protected_domains=frozenset(d.strip().lower() for d in raw.split(",") if d.strip()))


@dataclass
class _Collector:
    signals: list[Signal] = field(default_factory=list)
    _seen: set[tuple[str, str]] = field(default_factory=set)

    def add(self, name: str, severity, explanation: str) -> None:
        key = (name, explanation)
        if key not in self._seen:
            self._seen.add(key)
            self.signals.append(Signal(name, severity, explanation))


def analyze_links(
    email: ParsedEmail,
    *,
    domain_age: DomainAgeSource,
    reputation: Sequence[UrlReputationSource] = (),
    config: LinksConfig = LinksConfig(),
    now: datetime | None = None,
) -> AnalyzerResult:
    now = now or datetime.now(timezone.utc)
    out = _Collector()
    sender_domain = normalize(email.from_address.domain) if email.from_address else ""
    shorteners = SHORTENERS | config.extra_shorteners

    web_urls: dict[str, UrlParts] = {}  # first-seen order, one entry per URL
    for found in email.urls:
        parts = split_url(found.url)
        _check_link_text(found, parts, out)
        _check_structure(found, parts, out)
        if parts.is_web:
            web_urls.setdefault(found.url, parts)
            _check_domain_name(parts, config, out)
            if normalize(parts.host) in shorteners:
                out.add("url_shortener", "low",
                        f"{defang(found.url)} is a shortened link; its real destination is hidden.")
        if found.source == "html_form":
            target = defang(parts.host) if parts.host else "an unknown address"
            out.add("form_in_email", "medium",
                    f"The email contains a form that sends what you type to {target}; "
                    "legitimate emails almost never do.")

    _check_domain_ages(web_urls.values(), sender_domain, domain_age, config, now, out)
    _check_reputation(list(web_urls), reputation, config, out)
    return AnalyzerResult(analyzer=ANALYZER, status="analyzed", signals=out.signals)


# --- 1. link text vs. destination -------------------------------------------


def _check_link_text(found: FoundUrl, parts: UrlParts, out: _Collector) -> None:
    if not found.display_text or not parts.is_web or parts.ip:
        return
    match = _SHOWN_DOMAIN_RE.search(found.display_text)
    if not match:
        return  # "Click here": nothing claimed
    shown = normalize(match.group(1))
    if same_organization(shown, parts.host):
        return
    out.add("link_text_mismatch", "high",
            f"A link shows {defang(shown)} but really leads to {defang(parts.host)}.")


# --- 2. URL structure -------------------------------------------------------


def _check_structure(found: FoundUrl, parts: UrlParts, out: _Collector) -> None:
    if parts.scheme in DANGEROUS_SCHEMES:
        out.add("url_dangerous_scheme", "high",
                f"A link uses '{parts.scheme}:', which can run code or show a fake page "
                "without visiting any website.")
        return
    if not parts.is_web:
        return
    if parts.ip_obfuscated:
        out.add("url_ip_obfuscated", "high",
                f"A link hides an IP address ({defang(parts.ip)}) in an unusual number format "
                f"({defang(parts.host)}).")
    elif parts.ip:
        out.add("url_ip_host", "medium",
                f"A link points to a bare IP address ({defang(parts.ip)}) instead of a named website.")
    if parts.userinfo:
        out.add("url_userinfo", "high",
                f"A link starts with '{defang(parts.userinfo)}@', which looks like the site "
                f"name, but it really leads to {defang(parts.host)}.")
    if parts.host.startswith("xn--") or ".xn--" in parts.host:
        if mixed_scripts(parts.host_unicode):
            out.add("url_mixed_scripts", "high",
                    f"A link's domain mixes alphabets ({defang(parts.host_unicode)}) to imitate a familiar name.")
        else:
            out.add("url_punycode", "low",
                    f"A link uses an internationalized domain ({defang(parts.host_unicode)}).")
    elif mixed_scripts(parts.host_unicode):
        out.add("url_mixed_scripts", "high",
                f"A link's domain mixes alphabets ({defang(parts.host_unicode)}) to imitate a familiar name.")


# --- 3. look-alike domains --------------------------------------------------

_LOOKALIKE_TEXT = {
    "homoglyph": "uses characters that look like the real ones",
    "typo": "differs from it by one or two characters",
    "brand_in_subdomain": "puts the real name in front of a different domain",
    "brand_in_name": "contains the real name inside a different domain",
}


def _check_domain_name(parts: UrlParts, config: LinksConfig, out: _Collector) -> None:
    if parts.ip or not config.protected_domains:
        return
    match = find_lookalike(parts.host_unicode, config.protected_domains)
    if match is None:
        return
    severity = "medium" if match.kind == "brand_in_name" else "high"
    out.add(f"url_lookalike_{match.kind}", severity,
            f"A link goes to {defang(parts.host_unicode)}, which imitates {defang(match.protected)}: "
            f"it {_LOOKALIKE_TEXT[match.kind]}.")


# --- 5. domain age ----------------------------------------------------------


def _check_domain_ages(
    urls, sender_domain: str, source: DomainAgeSource, config: LinksConfig,
    now: datetime, out: _Collector,
) -> None:
    domains: list[str] = []
    for parts in urls:
        if parts.ip:
            continue
        # Only the organizational domain is looked up: a per-victim
        # subdomain ("8842.evil.example") must never leave the system.
        domain = org_domain(parts.host)
        if domain not in domains:
            domains.append(domain)
    if len(domains) > config.max_domain_lookups:
        out.add("too_many_link_domains", "info",
                f"The email links to {len(domains)} domains; only the first "
                f"{config.max_domain_lookups} were checked.")
        domains = domains[: config.max_domain_lookups]

    for domain in domains:
        answer = source.registration_date(domain)
        if answer.status != "ok" or answer.registered is None:
            continue  # unknown age is not a signal
        age_days = (now - answer.registered).days
        if age_days < config.new_domain_days:
            out.add("url_domain_new", "high",
                    f"A link goes to {defang(domain)}, registered only {max(age_days, 0)} days ago.")
        elif age_days < config.recent_domain_days:
            out.add("url_domain_recent", "medium",
                    f"A link goes to {defang(domain)}, registered {age_days} days ago.")


# --- 6. reputation ----------------------------------------------------------


def _check_reputation(
    urls: list[str], sources: Sequence[UrlReputationSource], config: LinksConfig, out: _Collector
) -> None:
    if not sources:
        return
    for url in urls[: config.max_reputation_lookups]:
        for source in sources:
            answer = source.check_url(url)
            if answer.status == "malicious":
                detail = f" ({answer.detail})" if answer.detail else ""
                out.add("url_known_malicious", "high",
                        f"{source.name} lists {defang(url)} as malicious{detail}.")
                break  # one listing is enough for this URL
