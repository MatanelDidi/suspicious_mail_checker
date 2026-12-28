"""Attachments analyzer. Payloads are inert placeholders with the right
magic bytes; reputation is faked."""

from __future__ import annotations

import hashlib
import io
import json
import urllib.error
import zipfile
from collections import Counter
from email.message import EmailMessage

import pytest
from conftest import load_builder, load_fixture
from fakes import FakeFileReputation

from emailcheck import parse_email, parse_submission
from emailcheck.analyzers import file_types
from emailcheck.analyzers.attachments import analyze_attachments
from emailcheck.analyzers.file_types import extensions, list_zip, ole_has_macros, pdf_keywords, sniff
from emailcheck.intel import malwarebazaar
from emailcheck.intel.malwarebazaar import MalwareBazaarReputation, parse_malwarebazaar
from emailcheck.models import to_dict

builder = load_builder()


def signal_counts(result) -> Counter:
    return Counter((s.name, s.severity) for s in result.signals)


def analyze_fixture(name: str, reputation=()):
    return analyze_attachments(parse_submission(load_fixture(name)).original, reputation=reputation)


def _email_with(*files: tuple[str, str, bytes], body: str = "See attached.") -> bytes:
    msg = EmailMessage()
    msg["From"] = "a@b.example"
    msg["Subject"] = "files"
    msg.set_content(body)
    for name, ctype, data in files:
        maintype, subtype = ctype.split("/")
        msg.add_attachment(data, maintype=maintype, subtype=subtype, filename=name)
    return msg.as_bytes()


# --- fixtures ---------------------------------------------------------------


def test_malicious_attachments():
    result = analyze_fixture("malware_attachments.eml")
    assert result.status == "analyzed"
    assert signal_counts(result) == Counter({
        ("attachment_double_extension", "high"): 1,
        ("attachment_executable", "high"): 2,
        ("attachment_filename_bidi", "high"): 1,
        ("attachment_executable_content", "high"): 1,
        ("attachment_archive_dangerous_entry", "high"): 1,
        ("attachment_encrypted_archive", "high"): 1,
        ("attachment_macro_office", "high"): 1,
        ("pdf_javascript", "high"): 1,
        ("pdf_auto_action", "low"): 1,
        ("attachment_html", "medium"): 1,
    })


def test_explanations_name_the_file_safely():
    result = analyze_fixture("malware_attachments.eml")
    texts = " ".join(s.explanation for s in result.signals)
    assert "invoice[RTL]fdp.exe" in texts
    assert "\u202e" not in texts, "direction characters must never reach a report"
    assert "mentions a password" in result.get("attachment_encrypted_archive").explanation


def test_macro_docm_with_hebrew_name():
    result = analyze_fixture("attachment.eml")
    assert signal_counts(result) == Counter({
        ("attachment_macro_office", "high"): 1,
        ("attachment_archive_unreadable", "low"): 1,  # the placeholder is not a real ZIP
    })


def test_no_attachments_no_signals():
    assert analyze_fixture("plain.eml").signals == []


def test_benign_attachments_produce_no_signals():
    docx = builder.make_zip({"[Content_Types].xml": b"<Types/>", "word/document.xml": b"<w:document/>"})
    zipped = builder.make_zip({"notes.txt": b"hello", "photo.jpg": b"\xff\xd8\xff\xe0 jpeg"})
    raw = _email_with(
        ("report.pdf", "application/pdf", b"%PDF-1.4\n1 0 obj << /Type /Catalog >> endobj\n%%EOF"),
        ("logo.png", "image/png", b"\x89PNG\r\n\x1a\n data"),
        ("letter.docx", "application/vnd.openxmlformats-officedocument.wordprocessingml.document", docx),
        ("photos.zip", "application/zip", zipped),
        ("data.csv", "text/csv", b"a,b\n1,2\n"),
    )
    assert analyze_attachments(parse_email(raw)).signals == []


def test_inline_forward_keeps_outer_attachments():
    raw = _email_with(("update.exe", "application/octet-stream", builder.FAKE_PE),
                      body="---------- Forwarded message ---------\nFrom: x@evil.example\n\nrun it\n")
    sub = parse_submission(raw)
    assert sub.forward_type == "inline"
    assert "attachment_executable" in analyze_attachments(sub.original).names()


# --- reputation -------------------------------------------------------------


def test_known_malware_by_hash_only():
    pe_hash = hashlib.sha256(builder.FAKE_PE).hexdigest()
    source = FakeFileReputation({pe_hash: "AgentTesla"})
    result = analyze_fixture("malware_attachments.eml", reputation=[source])
    assert result.get("attachment_known_malware").explanation == (
        "FakeBazaar knows 'Invoice_2026.pdf.exe' as malware (AgentTesla)."
    )
    # Three attachments share the same bytes: one lookup.
    assert source.queries.count(pe_hash) == 1
    assert all(len(q) == 64 for q in source.queries), "only hashes are sent"


def test_unknown_hash_is_not_a_signal():
    result = analyze_fixture("attachment.eml", reputation=[FakeFileReputation({})])
    assert "attachment_known_malware" not in result.names()


# --- safety -----------------------------------------------------------------


def test_zip_contents_are_never_decompressed(monkeypatch):
    """A 50 MB zip bomb entry is listed, never inflated."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("bomb.txt", b"\x00" * 50_000_000)
    data = buffer.getvalue()
    assert len(data) < 100_000

    def forbidden(*args, **kwargs):
        raise AssertionError("zip member was opened")

    monkeypatch.setattr(zipfile.ZipFile, "open", forbidden)
    monkeypatch.setattr(zipfile.ZipFile, "read", forbidden)
    listing = list_zip(data)
    assert listing.entries[0].size == 50_000_000
    raw = _email_with(("bomb.zip", "application/zip", data))
    analyze_attachments(parse_email(raw))


def test_analysis_is_offline_and_writes_nothing(sandbox):
    analyze_attachments(parse_email(RAW_MALWARE))


RAW_MALWARE = load_fixture("malware_attachments.eml")


def test_attachment_bytes_stay_out_of_json():
    email = parse_email(RAW_MALWARE)
    assert email.attachments[0].content == builder.FAKE_PE
    json.dumps(to_dict(email))  # bytes would make this raise
    assert "content" not in to_dict(email)["attachments"][0]
    assert "content=" not in repr(email.attachments[0])


# --- file type helpers ------------------------------------------------------


@pytest.mark.parametrize(
    ("data", "kind"),
    [
        (b"MZ\x90\x00", "pe"),
        (b"\x7fELF\x02", "elf"),
        (b"%PDF-1.7", "pdf"),
        (b"junk\n%PDF-1.4", "pdf"),
        (b"PK\x03\x04", "zip"),
        (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "ole"),
        (b"Rar!\x1a\x07\x01\x00", "rar"),
        (b"{\\rtf1\\ansi", "rtf"),
        (b"\xef\xbb\xbf  <!DOCTYPE html><html>", "html"),
        (b'<?xml version="1.0"?><svg xmlns="x"><script/></svg>', "svg"),
        (b"\x00" * 0x8001 + b"CD001", "iso"),
        (b"hello world", "unknown"),
    ],
)
def test_sniff(data, kind):
    assert sniff(data) == kind


@pytest.mark.parametrize(
    ("name", "exts"),
    [
        ("invoice.pdf.exe", ["pdf", "exe"]),
        ("evil.exe. . ", ["exe"]),  # Windows drops trailing dots and spaces
        ("invoice\u202efdp.exe", ["exe"]),
        ("README", []),
        ("archive.tar.gz", ["tar", "gz"]),
    ],
)
def test_extensions(name, exts):
    assert extensions(name) == exts


def test_pdf_keywords_decode_hex_escapes():
    counts = pdf_keywords(b"<< /S /J#61va#53cript /JS (x) /Launch /EmbeddedFile >>")
    assert counts == {"JavaScript": 1, "JS": 1, "Launch": 1, "EmbeddedFile": 1}


def test_ole_macro_marker():
    assert ole_has_macros(b"\xd0\xcf\x11\xe0" + "_VBA_PROJECT".encode("utf-16-le"))
    assert not ole_has_macros(b"\xd0\xcf\x11\xe0 plain document")


def test_corrupt_zip_is_reported_not_raised():
    assert list_zip(b"PK\x03\x04 truncated").error == "BadZipFile"


def test_zip_listing_is_capped(monkeypatch):
    monkeypatch.setattr(file_types, "MAX_ZIP_ENTRIES", 3)
    data = builder.make_zip({f"f{i}.txt": b"x" for i in range(10)})
    listing = list_zip(data)
    assert (len(listing.entries), listing.total) == (3, 10)


# --- MalwareBazaar adapter (urlopen stubbed: no network) --------------------


class _Response(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def test_parse_malwarebazaar():
    found = parse_malwarebazaar({"query_status": "ok", "data": [{"signature": "Emotet", "file_type": "exe"}]})
    assert (found.status, found.detail) == ("malicious", "Emotet")
    assert parse_malwarebazaar({"query_status": "hash_not_found"}).status == "unknown"
    assert parse_malwarebazaar({"query_status": "unknown_auth_key"}).status == "error"
    assert parse_malwarebazaar("junk").status == "error"


def test_malwarebazaar_sends_hash_and_key(monkeypatch):
    seen = {}

    def fake_urlopen(request, timeout):
        seen["url"] = request.full_url
        seen["headers"] = dict(request.header_items())
        seen["body"] = request.data
        return _Response(b'{"query_status": "hash_not_found"}')

    monkeypatch.setattr(malwarebazaar.urllib.request, "urlopen", fake_urlopen)
    answer = MalwareBazaarReputation("test-key").check_sha256("ab" * 32)
    assert answer.status == "unknown"
    assert seen["url"] == "https://mb-api.abuse.ch/api/v1/"
    assert seen["headers"]["Auth-key"] == "test-key"
    assert seen["body"] == b"query=get_info&hash=" + b"ab" * 32


def test_malwarebazaar_network_error(monkeypatch):
    def fail(request, timeout):
        raise urllib.error.URLError("down")

    monkeypatch.setattr(malwarebazaar.urllib.request, "urlopen", fail)
    assert MalwareBazaarReputation("k").check_sha256("00" * 32).status == "error"
