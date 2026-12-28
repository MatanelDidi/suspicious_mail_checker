"""Command line interface.

    emailcheck parse message.eml              # find the forwarded original
    emailcheck parse --direct message.eml     # parse the file as-is
    emailcheck analyze message.eml            # analyzers + verdict (uses DNS)
    emailcheck analyze --offline message.eml  # no network at all

With CONTENT_MODEL=claude, analyze also sends the email's subject and
visible text to Claude (never with --offline).
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from dataclasses import asdict
from pathlib import Path

from emailcheck.analyzers.attachments import analyze_attachments
from emailcheck.analyzers.content import analyze_content
from emailcheck.analyzers.headers import HeaderAnalyzerConfig, analyze_headers
from emailcheck.analyzers.links import LinksConfig, analyze_links
from emailcheck.forward import parse_submission
from emailcheck.intel.content_model import ContentModel
from emailcheck.intel.dns import DnsResolver, OfflineResolver
from emailcheck.intel.domain_age import DomainAgeSource, NoDomainAge
from emailcheck.intel.file_reputation import FileReputationSource
from emailcheck.intel.reputation import UrlReputationSource
from emailcheck.models import to_dict
from emailcheck.parser import MAX_EMAIL_BYTES, parse_email
from emailcheck.verdict import decide


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="emailcheck", description="Suspicious email checker."
    )
    commands = parser.add_subparsers(dest="command", required=True)

    parse_cmd = commands.add_parser("parse", help="parse an .eml file and print JSON")
    parse_cmd.add_argument("path", type=Path, help="path to an .eml file")
    parse_cmd.add_argument(
        "--direct",
        action="store_true",
        help="treat the file as the suspicious email itself (no forward detection)",
    )
    parse_cmd.add_argument("--indent", type=int, default=2, help="JSON indent (default 2)")

    analyze_cmd = commands.add_parser(
        "analyze", help="analyze an .eml file and print the verdict and signals"
    )
    analyze_cmd.add_argument("path", type=Path, help="path to an .eml file")
    analyze_cmd.add_argument(
        "--offline",
        action="store_true",
        help="skip DNS, RDAP, reputation and language-model calls (no network access)",
    )
    analyze_cmd.add_argument("--indent", type=int, default=2, help="JSON indent (default 2)")
    return parser


def _write_json(data: object, indent: int) -> None:
    text = json.dumps(data, ensure_ascii=False, indent=indent) + "\n"
    # Write UTF-8 bytes directly: Hebrew must print correctly even when the
    # console's default encoding (e.g. cp1252 on Windows) cannot hold it.
    sys.stdout.buffer.write(text.encode("utf-8"))
    sys.stdout.flush()


def _read_email(path: Path) -> bytes | None:
    try:
        if path.stat().st_size > MAX_EMAIL_BYTES:
            print(f"error: {path} is larger than {MAX_EMAIL_BYTES} bytes", file=sys.stderr)
            return None
        return path.read_bytes()
    except OSError as exc:
        print(f"error: cannot read {path}: {exc.strerror}", file=sys.stderr)
        return None


def _resolver(offline: bool) -> DnsResolver:
    if offline:
        return OfflineResolver()
    from emailcheck.intel.dnspython_resolver import DnsPythonResolver

    return DnsPythonResolver()


def _link_sources(offline: bool) -> tuple[DomainAgeSource, list[UrlReputationSource]]:
    if offline:
        return NoDomainAge(), []
    from emailcheck.intel.rdap_domain_age import RdapDomainAge

    reputation: list[UrlReputationSource] = []
    abusech_key = os.environ.get("ABUSECH_AUTH_KEY", "")
    if abusech_key:
        from emailcheck.intel.urlhaus import UrlhausReputation

        reputation.append(UrlhausReputation(abusech_key))
    return RdapDomainAge(), reputation


def _file_sources(offline: bool) -> list[FileReputationSource]:
    abusech_key = os.environ.get("ABUSECH_AUTH_KEY", "")
    if offline or not abusech_key:
        return []
    from emailcheck.intel.malwarebazaar import MalwareBazaarReputation

    return [MalwareBazaarReputation(abusech_key)]


def _content_model(offline: bool) -> ContentModel | None:
    """The language model, only when explicitly enabled: it sees email text."""
    provider = os.environ.get("CONTENT_MODEL", "").strip().lower()
    if offline or not provider:
        return None
    if provider == "claude":
        from emailcheck.intel.claude_content import (
            DEFAULT_EFFORT,
            DEFAULT_MODEL,
            ClaudeContentModel,
        )

        import anthropic

        try:
            return ClaudeContentModel(
                model=os.environ.get("CLAUDE_MODEL") or DEFAULT_MODEL,
                effort=os.environ.get("CLAUDE_EFFORT") or DEFAULT_EFFORT,
            )
        except anthropic.AnthropicError as exc:
            # Never echo the exception text: it can name credential files.
            raise ValueError(
                f"CONTENT_MODEL=claude but no Anthropic credentials were found "
                f"({type(exc).__name__}); set ANTHROPIC_API_KEY or run `ant auth login`"
            ) from None
    raise ValueError(f"unknown CONTENT_MODEL: {provider!r} (supported: claude)")


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    raw = _read_email(args.path)
    if raw is None:
        return 2

    if args.command == "parse":
        result = parse_email(raw) if args.direct else parse_submission(raw)
        _write_json(to_dict(result), args.indent)
        return 0

    if args.command == "analyze":
        # Check the configuration before any lookup runs.
        try:
            model = _content_model(args.offline)
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        submission = parse_submission(raw)
        headers = analyze_headers(
            submission.original, _resolver(args.offline), HeaderAnalyzerConfig.from_env()
        )
        domain_age, reputation = _link_sources(args.offline)
        links = analyze_links(
            submission.original,
            domain_age=domain_age,
            reputation=reputation,
            config=LinksConfig.from_env(),
        )
        attachments = analyze_attachments(submission.original, reputation=_file_sources(args.offline))
        content = analyze_content(submission.original, model=model)
        results = [headers, links, attachments, content]
        _write_json(
            {
                "verdict": asdict(decide(results)),
                "forward_type": submission.forward_type,
                "forwarder": to_dict(submission.forwarder) if submission.forwarder else None,
                "notes": submission.notes,
                "results": [asdict(r) for r in results],
            },
            args.indent,
        )
        return 0

    return 1  # unreachable: argparse enforces a command


if __name__ == "__main__":
    raise SystemExit(main())
