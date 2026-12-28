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


RAW_SPOOF = load_fixture("display_name_spoof.eml")


@pytest.mark.parametrize("name", FIXTURE_NAMES)
def test_cli_analyze_offline_every_fixture(name, capsysbinary, monkeypatch):
    monkeypatch.setenv("TRUSTED_AUTHSERV_IDS", "mx.fabrikam.example")
    monkeypatch.setenv("INTERNAL_MAIL_HOSTS", "mx.fabrikam.example")
    code, out = _run(capsysbinary, ["analyze", "--offline", str(FIXTURES_DIR / name)])
    assert code == 0
    data = json.loads(out)
    assert data["verdict"]["level"] in {"no_suspicious_signs", "suspicious", "malicious"}
    headers, links, attachments, content = data["results"]
    assert headers["analyzer"] == "headers"
    assert links["analyzer"] == "links"
    assert links["status"] == "analyzed"
    assert attachments["analyzer"] == "attachments"
    assert content["analyzer"] == "content"
    assert content["status"] == "analyzed"
    if "inline" in name:
        assert headers["status"] == "not_analyzed"


def test_cli_analyze_offline_makes_no_network_calls(capsysbinary, monkeypatch, tmp_path, sandbox):
    monkeypatch.setenv("TRUSTED_AUTHSERV_IDS", "mx.fabrikam.example")
    monkeypatch.setenv("PROTECTED_DOMAINS", "contoso-bank.example")
    monkeypatch.setenv("ABUSECH_AUTH_KEY", "must-not-be-used-offline")
    monkeypatch.setenv("CONTENT_MODEL", "claude")  # --offline must still skip it
    code, out = _run(capsysbinary, ["analyze", "--offline", str(FIXTURES_DIR / "link_tricks.eml")])
    assert code == 0
    headers, links, attachments, content = json.loads(out)["results"]
    assert not any(s["name"].startswith("model_") for s in content["signals"])
    assert "auth_results_missing" in {s["name"] for s in headers["signals"]}
    link_names = {s["name"] for s in links["signals"]}
    assert {"url_userinfo", "url_lookalike_homoglyph"} <= link_names
    assert "url_domain_new" not in link_names  # no RDAP offline
    assert attachments["signals"] == []


def test_cli_analyze_attachments_offline(capsysbinary, sandbox):
    code, out = _run(capsysbinary, ["analyze", "--offline", str(FIXTURES_DIR / "malware_attachments.eml")])
    assert code == 0
    attachments = json.loads(out)["results"][2]
    assert {"attachment_executable", "attachment_encrypted_archive"} <= {s["name"] for s in attachments["signals"]}


def test_cli_analyze_content_offline(capsysbinary, sandbox):
    code, out = _run(capsysbinary, ["analyze", "--offline", str(FIXTURES_DIR / "prompt_injection.eml")])
    assert code == 0
    content = json.loads(out)["results"][3]
    assert "content_hidden_prompt_injection" in {s["name"] for s in content["signals"]}


def test_cli_analyze_prints_verdict_with_reasons(capsysbinary, sandbox):
    code, out = _run(capsysbinary, ["analyze", "--offline", str(FIXTURES_DIR / "ceo_fraud_he.eml")])
    assert code == 0
    verdict = json.loads(out)["verdict"]
    assert verdict["level"] == "malicious"
    [reason] = [r for r in verdict["reasons"] if r["rule"] == "ceo_fraud_pattern"]
    assert {"content_payment_request", "content_secrecy"} <= {s["name"] for s in reason["signals"]}
    assert all(set(s) == {"name", "severity", "explanation"} for s in reason["signals"])


def test_cli_unknown_content_model_is_an_error(capsys, monkeypatch, sandbox):
    # Fails before any DNS or other lookup runs.
    monkeypatch.setenv("CONTENT_MODEL", "some-other-llm")
    code = main(["analyze", str(FIXTURES_DIR / "plain.eml")])
    assert code == 2
    assert "unknown CONTENT_MODEL" in capsys.readouterr().err


def test_cli_content_model_without_credentials_is_an_error(capsys, monkeypatch, tmp_path, sandbox):
    monkeypatch.setenv("CONTENT_MODEL", "claude")
    for name in ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_PROFILE"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("ANTHROPIC_CONFIG_DIR", str(tmp_path))  # no `ant` login here
    code = main(["analyze", str(FIXTURES_DIR / "plain.eml")])
    assert code == 2
    assert "no Anthropic credentials" in capsys.readouterr().err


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
