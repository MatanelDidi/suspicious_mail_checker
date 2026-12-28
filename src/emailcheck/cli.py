"""Command line interface.

    emailcheck parse message.eml              # find the forwarded original
    emailcheck parse --direct message.eml     # parse the file as-is
    emailcheck analyze message.eml            # analyzers + verdict (uses DNS)
    emailcheck analyze --offline message.eml  # no network at all
    emailcheck serve [--once]                 # run the mailbox service
    emailcheck purge                          # apply content retention now
    emailcheck stats                          # counts for measurement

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

from emailcheck.forward import parse_submission
from emailcheck.models import to_dict
from emailcheck.parser import MAX_EMAIL_BYTES, parse_email
from emailcheck.pipeline import ConfigError, analyze, sources_from_env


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

    for name, text in (
        ("serve", "read the mailbox, reply in Hebrew, store results"),
        ("purge", "delete stored email content older than the retention period"),
        ("stats", "print submission counts as JSON"),
    ):
        cmd = commands.add_parser(name, help=text)
        cmd.add_argument(
            "--env-file", type=Path, default=Path(".env"), help="settings file (default .env)"
        )
        if name == "serve":
            cmd.add_argument("--once", action="store_true", help="one pass, then exit")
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


def _service(args: argparse.Namespace) -> int:
    import logging

    from emailcheck.service.config import ServiceConfig, load_env_file
    from emailcheck.service.store import Store

    load_env_file(args.env_file)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")

    if args.command == "stats":
        path = os.environ.get("DATABASE_PATH", "").strip() or "data/results.sqlite3"
        store = Store(path)
        _write_json(asdict(store.stats()), 2)
        return 0

    try:
        config = ServiceConfig.from_env()
        sources = sources_from_env(offline=False) if args.command == "serve" else None
    except ConfigError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    store = Store(config.database_path)

    if args.command == "purge":
        from datetime import datetime, timezone

        count = store.purge_content(datetime.now(timezone.utc), config.raw_retention_days)
        print(f"removed content of {count} submission(s)")
        return 0

    from emailcheck.service.mail import ImapMailbox, SmtpSender
    from emailcheck.service.runner import poll_once, run_forever

    def open_mailbox() -> ImapMailbox:
        return ImapMailbox(
            config.imap_host,
            config.imap_port,
            config.imap_user,
            config.imap_password,
            folder=config.imap_folder,
            delete_when_done=config.delete_from_mailbox,
        )

    sender = SmtpSender(
        config.smtp_host,
        config.smtp_port,
        config.smtp_user,
        config.smtp_password,
        security=config.smtp_security,
    )
    kwargs = dict(
        config=config, store=store, open_mailbox=open_mailbox, sender=sender, sources=sources
    )
    if args.once:
        poll_once(**kwargs)
    else:
        try:
            run_forever(**kwargs)
        except KeyboardInterrupt:
            pass
    return 0


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    if args.command in {"serve", "purge", "stats"}:
        return _service(args)
    raw = _read_email(args.path)
    if raw is None:
        return 2

    if args.command == "parse":
        result = parse_email(raw) if args.direct else parse_submission(raw)
        _write_json(to_dict(result), args.indent)
        return 0

    if args.command == "analyze":
        try:
            sources = sources_from_env(args.offline)  # before any lookup runs
        except ConfigError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        submission = parse_submission(raw)
        analysis = analyze(submission.original, sources)
        _write_json(
            {
                "verdict": asdict(analysis.verdict),
                "forward_type": submission.forward_type,
                "forwarder": to_dict(submission.forwarder) if submission.forwarder else None,
                "notes": submission.notes,
                "results": [asdict(r) for r in analysis.results],
            },
            args.indent,
        )
        return 0

    return 1  # unreachable: argparse enforces a command


if __name__ == "__main__":
    raise SystemExit(main())
