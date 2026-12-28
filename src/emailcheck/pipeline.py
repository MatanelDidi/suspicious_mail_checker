"""One analysis, shared by the CLI and the service: four analyzers, one verdict.

The external sources are chosen once (from the environment, or offline) and
passed in, so tests can hand in fakes and nothing here reaches the network
on its own.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field

from emailcheck.analyzers.attachments import analyze_attachments
from emailcheck.analyzers.content import analyze_content
from emailcheck.analyzers.headers import HeaderAnalyzerConfig, analyze_headers
from emailcheck.analyzers.links import LinksConfig, analyze_links
from emailcheck.intel.content_model import ContentModel
from emailcheck.intel.dns import DnsResolver, OfflineResolver
from emailcheck.intel.domain_age import DomainAgeSource, NoDomainAge
from emailcheck.intel.file_reputation import FileReputationSource
from emailcheck.intel.reputation import UrlReputationSource
from emailcheck.models import ParsedEmail
from emailcheck.signals import AnalyzerResult
from emailcheck.verdict import Verdict, decide


class ConfigError(ValueError):
    """The environment asks for something that cannot be set up."""


@dataclass
class Sources:
    resolver: DnsResolver = field(default_factory=OfflineResolver)
    domain_age: DomainAgeSource = field(default_factory=NoDomainAge)
    url_reputation: list[UrlReputationSource] = field(default_factory=list)
    file_reputation: list[FileReputationSource] = field(default_factory=list)
    content_model: ContentModel | None = None
    headers_config: HeaderAnalyzerConfig = field(default_factory=HeaderAnalyzerConfig)
    links_config: LinksConfig = field(default_factory=LinksConfig)


@dataclass
class Analysis:
    results: list[AnalyzerResult]
    verdict: Verdict


def analyze(email: ParsedEmail, sources: Sources) -> Analysis:
    results = [
        analyze_headers(email, sources.resolver, sources.headers_config),
        analyze_links(
            email,
            domain_age=sources.domain_age,
            reputation=sources.url_reputation,
            config=sources.links_config,
        ),
        analyze_attachments(email, reputation=sources.file_reputation),
        analyze_content(email, model=sources.content_model),
    ]
    return Analysis(results=results, verdict=decide(results))


def content_model_from_env(offline: bool) -> ContentModel | None:
    """The language model, only when explicitly enabled: it sees email text."""
    provider = os.environ.get("CONTENT_MODEL", "").strip().lower()
    if offline or not provider:
        return None
    if provider != "claude":
        raise ConfigError(f"unknown CONTENT_MODEL: {provider!r} (supported: claude)")

    import anthropic

    from emailcheck.intel.claude_content import DEFAULT_EFFORT, DEFAULT_MODEL, ClaudeContentModel

    try:
        return ClaudeContentModel(
            model=os.environ.get("CLAUDE_MODEL") or DEFAULT_MODEL,
            effort=os.environ.get("CLAUDE_EFFORT") or DEFAULT_EFFORT,
        )
    except anthropic.AnthropicError as exc:
        # Never echo the exception text: it can name credential files.
        raise ConfigError(
            f"CONTENT_MODEL=claude but no Anthropic credentials were found "
            f"({type(exc).__name__}); set ANTHROPIC_API_KEY or run `ant auth login`"
        ) from None


def sources_from_env(offline: bool) -> Sources:
    """Real sources as configured; with offline=True, nothing touches the network."""
    model = content_model_from_env(offline)  # first: fail before any setup
    sources = Sources(
        content_model=model,
        headers_config=HeaderAnalyzerConfig.from_env(),
        links_config=LinksConfig.from_env(),
    )
    if offline:
        return sources

    from emailcheck.intel.dnspython_resolver import DnsPythonResolver
    from emailcheck.intel.rdap_domain_age import RdapDomainAge

    sources.resolver = DnsPythonResolver()
    sources.domain_age = RdapDomainAge()
    abusech_key = os.environ.get("ABUSECH_AUTH_KEY", "")
    if abusech_key:
        from emailcheck.intel.malwarebazaar import MalwareBazaarReputation
        from emailcheck.intel.urlhaus import UrlhausReputation

        sources.url_reputation = [UrlhausReputation(abusech_key)]
        sources.file_reputation = [MalwareBazaarReputation(abusech_key)]
    return sources
