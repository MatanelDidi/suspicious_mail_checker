"""Command line interface.

    emailcheck parse message.eml              # find the forwarded original
    emailcheck parse --direct message.eml     # parse the file as-is
    emailcheck analyze message.eml            # run the analyzers (uses DNS)
    emailcheck analyze --offline message.eml  # no network at all
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from dataclasses import asdict
from pathlib import Path

from emailcheck.analyzers.attachments import analyze_attachments
from emailcheck.analyzers.headers import HeaderAnalyzerConfig, analyze_headers
from emailcheck.analyzers.links import LinksConfig, analyze_links
from emailcheck.forward import parse_submission
from emailcheck.intel.dns import DnsResolver, OfflineResolver
from emailcheck.intel.domain_age import DomainAgeSource, NoDomainAge
from emailcheck.intel.file_reputation import FileReputationSource
from emailcheck.intel.reputation import UrlReputationSource
from emailcheck.models import to_dict
from emailcheck.parser import MAX_EMAIL_BYTES, parse_email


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

    analyze_cmd = commands.add_parser("analyze", help="analyze an .eml file and print signals")
    analyze_cmd.add_argument("path", type=Path, help="path to an .eml file")
    analyze_cmd.add_argument(
        "--offline",
        action="store_true",
        help="skip DNS, RDAP and reputation lookups (no network access)",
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
        _write_json(
            {
                "forward_type": submission.forward_type,
                "forwarder": to_dict(submission.forwarder) if submission.forwarder else None,
                "notes": submission.notes,
                "results": [asdict(headers), asdict(links), asdict(attachments)],
            },
            args.indent,
        )
        return 0

    return 1  # unreachable: argparse enforces a command


if __name__ == "__main__":
    raise SystemExit(main())
