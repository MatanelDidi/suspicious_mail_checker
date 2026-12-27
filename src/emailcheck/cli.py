"""Command line interface.

    emailcheck parse message.eml           # find the forwarded original
    emailcheck parse --direct message.eml  # parse the file as-is
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from emailcheck.forward import parse_submission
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
    return parser


def _write_json(data: object, indent: int) -> None:
    text = json.dumps(data, ensure_ascii=False, indent=indent) + "\n"
    # Write UTF-8 bytes directly: Hebrew must print correctly even when the
    # console's default encoding (e.g. cp1252 on Windows) cannot hold it.
    sys.stdout.buffer.write(text.encode("utf-8"))
    sys.stdout.flush()


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)

    if args.command == "parse":
        try:
            size = args.path.stat().st_size
            if size > MAX_EMAIL_BYTES:
                print(f"error: {args.path} is larger than {MAX_EMAIL_BYTES} bytes", file=sys.stderr)
                return 2
            raw = args.path.read_bytes()
        except OSError as exc:
            print(f"error: cannot read {args.path}: {exc.strerror}", file=sys.stderr)
            return 2
        result = parse_email(raw) if args.direct else parse_submission(raw)
        _write_json(to_dict(result), args.indent)
        return 0

    return 1  # unreachable: argparse enforces a command


if __name__ == "__main__":
    raise SystemExit(main())
