"""Parser tests against the synthetic fixtures."""

from __future__ import annotations

import hashlib

import pytest
from conftest import FIXTURE_NAMES, load_builder, load_fixture

from emailcheck import Address, FoundUrl, parse_email, parse_submission

builder = load_builder()


def test_fixtures_match_generator():
    """The committed .eml files are exactly what build_fixtures.py writes."""
    for name, template in builder.FIXTURES.items():
        expected = "\r\n".join(template.lstrip("\n").split("\n")).encode("ascii")
        assert load_fixture(name) == expected, f"{name} is stale; rerun build_fixtures.py"


# --- plain ------------------------------------------------------------------


def test_plain_headers_and_addresses():
    email = parse_email(load_fixture("plain.eml"))
    assert email.from_address == Address("Dana Levi", "dana@contoso.example")
    assert email.from_address.domain == "contoso.example"
    assert email.to == [Address("Yossi Cohen", "yossi@fabrikam.example")]
    assert email.reply_to == []
    assert email.subject == "Lunch on Thursday"
    assert email.message_id == "<plain-001@contoso.example>"
    assert email.date == "Mon, 21 Dec 2026 09:14:00 +0200"


def test_plain_keeps_all_headers_unfolded():
    email = parse_email(load_fixture("plain.eml"))
    names = [name for name, _ in email.headers]
    assert names[:4] == ["Return-Path", "Received", "Authentication-Results", "From"]
    (auth,) = email.header_values("authentication-results")
    assert "\n" not in auth
    assert "spf=pass" in auth and "dmarc=pass header.from=contoso.example" in auth


def test_plain_body_and_url_without_trailing_period():
    email = parse_email(load_fixture("plain.eml"))
    assert email.text_body.startswith("Hi Yossi,\n\nAre we still on")
    assert "\r" not in email.text_body
    assert email.html_body == ""
    assert email.urls == [FoundUrl("https://intranet.contoso.example/cafeteria/menu", "text")]
    assert email.attachments == []
    assert email.headers_unavailable is False


# --- HTML with links --------------------------------------------------------


def test_html_links_reply_to_and_bodies():
    email = parse_email(load_fixture("html_links.eml"))
    assert email.from_address.domain == "c0ntoso-bank.example"
    assert email.reply_to == [Address("", "support@mailbox-help.example")]
    assert "<b>locked</b>" in email.html_body
    assert "Your account is locked." in email.text_body


def test_html_links_finds_every_url_kind():
    urls = parse_email(load_fixture("html_links.eml")).urls
    assert FoundUrl("http://c0ntoso-bank.example/verify?id=8842", "text") in urls
    # Link text shows one URL, href goes elsewhere; &amp; is decoded.
    assert (
        FoundUrl(
            "http://c0ntoso-bank.example/verify?id=8842&s=1",
            "html_href",
            "https://www.contoso-bank.example/account",
        )
        in urls
    )
    assert FoundUrl("https://short.example/3xYz", "html_href", "click here") in urls
    assert FoundUrl("http://collect.c0ntoso-bank.example/post", "html_form") in urls
    assert FoundUrl("http://track.mailer.example/open.gif?u=42", "html_src") in urls
    assert FoundUrl("www.contoso-bank.example", "html_text") in urls
    assert len(urls) == len(set(urls)), "duplicates must be removed"


# --- attachments ------------------------------------------------------------


def test_attachments_metadata_and_hashes():
    email = parse_email(load_fixture("attachment.eml"))
    assert [a.filename for a in email.attachments] == ["invoice.pdf", "חשבונית.docm"]

    pdf, docm = email.attachments
    assert pdf.content_type == "application/pdf"
    assert pdf.size == len(builder.INVOICE_PDF)
    assert pdf.sha256 == hashlib.sha256(builder.INVOICE_PDF).hexdigest()
    assert pdf.disposition == "attachment"

    assert docm.content_type == "application/vnd.ms-word.document.macroenabled.12"
    assert docm.sha256 == hashlib.sha256(builder.MACRO_DOCM).hexdigest()
    # The attachment bodies must not leak into the text body.
    assert email.text_body.strip() == "Please see the attached invoice and pay today."


# --- Hebrew -----------------------------------------------------------------


def test_hebrew_encoded_headers_are_decoded():
    email = parse_email(load_fixture("hebrew.eml"))
    assert email.from_address == Address("בנק הדוגמה - שירות לקוחות", "alerts@bank-hadugma.example")
    assert email.to == [Address("יוסי כהן", "yossi@fabrikam.example")]
    assert email.subject == "החשבון שלך הוגבל - נדרש אימות מיידי"


def test_hebrew_rtl_bodies_and_links():
    email = parse_email(load_fixture("hebrew.eml"))
    assert email.text_body == builder.HEBREW_TEXT
    assert '<html dir="rtl" lang="he">' in email.html_body
    assert FoundUrl("http://bank-hadugma-verify.example/login", "text") in email.urls
    assert (
        FoundUrl("http://bank-hadugma-verify.example/login", "html_href", "לכניסה לחשבון")
        in email.urls
    )


# --- every fixture ----------------------------------------------------------


# Read before any test runs, so the sandbox below can forbid file access.
RAW_FIXTURES = {name: load_fixture(name) for name in FIXTURE_NAMES}


@pytest.mark.parametrize("name", FIXTURE_NAMES)
def test_parsing_is_offline_and_writes_nothing(name, sandbox):
    raw = RAW_FIXTURES[name]
    submission = parse_submission(raw)
    direct = parse_email(raw)
    assert submission.original is not None and direct is not None


def test_sandbox_really_blocks_writes_and_network(sandbox, tmp_path):
    """Guard the guard: the sandbox above must catch what it claims to."""
    import socket

    with pytest.raises(AssertionError, match="file write"):
        open(tmp_path / "x.bin", "wb")
    with pytest.raises(AssertionError, match="network"):
        socket.create_connection(("192.0.2.1", 80))


@pytest.mark.parametrize("name", FIXTURE_NAMES)
def test_fixture_has_no_defects(name):
    assert parse_submission(load_fixture(name)).original.defects == []
