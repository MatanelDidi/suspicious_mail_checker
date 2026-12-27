from __future__ import annotations

import json
import subprocess
import sys

import pytest
from conftest import FIXTURE_NAMES, FIXTURES_DIR, load_fixture

from emailcheck import parse_email, parse_submission
from emailcheck.cli import main
from emailcheck.models import to_dict


def _run(capsysbinary, argv):
    code = main(argv)
    out = capsysbinary.readouterr().out.decode("utf-8")
    return code, out


@pytest.mark.parametrize("name", FIXTURE_NAMES)
def test_cli_prints_submission_json_for_every_fixture(name, capsysbinary):
    code, out = _run(capsysbinary, ["parse", str(FIXTURES_DIR / name)])
    assert code == 0
    data = json.loads(out)
    expected = json.loads(json.dumps(to_dict(parse_submission(load_fixture(name)))))
    assert data == expected
    assert set(data) == {"forwarder", "forward_type", "original", "forwarder_note", "notes"}


@pytest.mark.parametrize("name", FIXTURE_NAMES)
def test_cli_direct_mode(name, capsysbinary):
    code, out = _run(capsysbinary, ["parse", "--direct", str(FIXTURES_DIR / name)])
    assert code == 0
    assert json.loads(out) == json.loads(json.dumps(to_dict(parse_email(load_fixture(name)))))


def test_cli_hebrew_is_written_as_utf8_not_escaped(capsysbinary):
    _, out = _run(capsysbinary, ["parse", str(FIXTURES_DIR / "hebrew.eml")])
    assert "החשבון שלך הוגבל" in out


def test_cli_missing_file(capsys, tmp_path):
    assert main(["parse", str(tmp_path / "nope.eml")]) == 2
    assert "cannot read" in capsys.readouterr().err


def test_cli_as_module_subprocess():
    """End to end: `python -m emailcheck parse file.eml`."""
    result = subprocess.run(
        [sys.executable, "-m", "emailcheck", "parse", str(FIXTURES_DIR / "hebrew_inline_forward.eml")],
        capture_output=True,
        check=True,
    )
    data = json.loads(result.stdout.decode("utf-8"))
    assert data["forward_type"] == "inline"
    assert data["original"]["headers_unavailable"] is True
