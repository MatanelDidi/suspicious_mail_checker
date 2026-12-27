"""Forward detection: as attachment, inline, or none."""

from __future__ import annotations

import hashlib
from email.message import EmailMessage

from conftest import load_builder, load_fixture

from emailcheck import Address, FoundUrl, parse_email, parse_submission

builder = load_builder()


def _outer(body: str = "Please check this.") -> EmailMessage:
    msg = EmailMessage()
    msg["From"] = "Yossi Cohen <yossi@fabrikam.example>"
    msg["To"] = "checker@fabrikam.example"
    msg["Subject"] = "FW: suspicious"
    msg.set_content(body)
    return msg


# --- forward as attachment --------------------------------------------------


def test_forward_attachment_extracts_inner_email():
    sub = parse_submission(load_fixture("forward_attachment.eml"))
    assert sub.forward_type == "attachment"
    assert sub.forwarder == Address("Yossi Cohen", "yossi@fabrikam.example")
    original = sub.original
    assert original.headers_unavailable is False
    assert original.from_address == Address("Contoso Bank Security", "security@c0ntoso-bank.example")
    assert original.subject == "Action required: your account is locked"
    assert original.message_id == "<phish-002@mailer.example>"


def test_forward_attachment_keeps_original_headers_intact():
    original = parse_submission(load_fixture("forward_attachment.eml")).original
    (received,) = original.header_values("Received")
    assert "smtp.mailer.example [198.51.100.77]" in received
    (auth,) = original.header_values("Authentication-Results")
    assert "spf=softfail" in auth and "dmarc=fail header.from=c0ntoso-bank.example" in auth
    assert original.header_values("Return-Path") == ["<bounce@mailer.example>"]


def test_forward_attachment_does_not_mix_outer_and_inner_parts():
    original = parse_submission(load_fixture("forward_attachment.eml")).original
    # The forwarder's note and signature logo belong to the outer message.
    assert "Is it real?" not in original.text_body
    assert original.attachments == []
    assert FoundUrl("https://short.example/3xYz", "html_href", "click here") in original.urls


def test_forward_attachment_same_result_as_parsing_inner_directly():
    via_forward = parse_submission(load_fixture("forward_attachment.eml")).original
    direct = parse_submission(load_fixture("html_links.eml")).original
    assert via_forward.urls == direct.urls
    assert via_forward.text_body == direct.text_body
    assert via_forward.headers == direct.headers


def test_eml_file_attached_as_octet_stream():
    inner = load_fixture("html_links.eml")
    msg = _outer()
    msg.add_attachment(inner, maintype="application", subtype="octet-stream", filename="phish.eml")
    sub = parse_submission(msg.as_bytes())
    assert sub.forward_type == "attachment"
    assert sub.original.message_id == "<phish-002@mailer.example>"


def test_base64_encoded_message_rfc822_part():
    """Not allowed by RFC 2046, but some clients do it anyway."""
    inner = load_fixture("plain.eml")
    msg = _outer()
    msg.add_attachment(inner, maintype="message", subtype="rfc822", cte="base64", filename="x.eml")
    sub = parse_submission(msg.as_bytes())
    assert sub.forward_type == "attachment"
    assert sub.original.subject == "Lunch on Thursday"


def test_outlook_msg_attachment_is_reported_not_parsed():
    msg = _outer()
    msg.add_attachment(b"\xd0\xcf\x11\xe0 fake", maintype="application",
                       subtype="vnd.ms-outlook", filename="phish.msg")
    sub = parse_submission(msg.as_bytes())
    assert sub.forward_type == "none"
    assert any(".msg" in note for note in sub.notes)


def test_multiple_attached_emails_uses_first_and_notes_it():
    msg = _outer()
    msg.add_attachment(load_fixture("plain.eml"), maintype="application",
                       subtype="octet-stream", filename="a.eml")
    msg.add_attachment(load_fixture("hebrew.eml"), maintype="application",
                       subtype="octet-stream", filename="b.eml")
    sub = parse_submission(msg.as_bytes())
    assert sub.original.subject == "Lunch on Thursday"
    assert any("2 attached emails" in note for note in sub.notes)


# --- inline forward ---------------------------------------------------------


def test_inline_forward_recovers_pseudo_headers():
    sub = parse_submission(load_fixture("inline_forward.eml"))
    assert sub.forward_type == "inline"
    assert sub.forwarder_note == "Is this legit? Looks weird to me."
    original = sub.original
    assert original.headers_unavailable is True
    assert original.from_address == Address("Contoso Bank Security", "security@c0ntoso-bank.example")
    assert original.subject == "Action required: your account is locked"
    assert original.date == "Mon, Dec 21, 2026 at 8:02 AM"
    assert original.to == [Address("", "yossi@fabrikam.example")]
    assert original.message_id is None
    assert [name for name, _ in original.headers] == ["From", "Date", "Subject", "To"]


def test_inline_forward_body_and_links():
    original = parse_submission(load_fixture("inline_forward.eml")).original
    assert original.text_body.startswith("Dear customer,")
    assert "Is this legit" not in original.text_body
    assert FoundUrl("http://c0ntoso-bank.example/verify?id=8842", "html_href", "Verify now") in original.urls


def test_hebrew_inline_forward_legacy_charset():
    sub = parse_submission(load_fixture("hebrew_inline_forward.eml"))
    assert sub.forward_type == "inline"
    assert sub.forwarder == Address("יוסי כהן", "yossi@fabrikam.example")
    assert sub.forwarder_note == "מה זה? נראה חשוד."
    original = sub.original
    # RLM marks around the display name are stripped from pseudo-headers.
    assert original.from_address == Address("שירות לקוחות", "service@hadugma-support.example")
    assert original.subject == "הזכייה שלך ממתינה לאישור"
    assert original.urls == [FoundUrl("https://prize-hadugma.example/claim", "text")]


def test_iso_8859_8_i_encoded_word_in_header():
    """Python has no 'iso-8859-8-i' codec; the parser maps it to iso-8859-8."""
    outer = parse_email(load_fixture("hebrew_inline_forward.eml"))
    assert outer.subject == "הועבר: הזכייה שלך ממתינה לאישור"
    assert "הועבר" in dict(outer.headers)["Subject"]


def test_outlook_style_inline_forward_with_mailto():
    body = (
        "FYI\n\n"
        "________________________________\n"
        "From: IT Helpdesk [mailto:helpdesk@it-support.example]\n"
        "Sent: Monday, December 21, 2026 8:02 AM\n"
        "To: Yossi Cohen\n"
        "Subject: Password expires today\n\n"
        "Reset it here: https://it-support.example/reset\n"
    )
    sub = parse_submission(_outer(body).as_bytes())
    assert sub.forward_type == "inline"
    assert sub.original.from_address == Address("IT Helpdesk", "helpdesk@it-support.example")
    assert sub.original.date == "Monday, December 21, 2026 8:02 AM"
    assert sub.original.subject == "Password expires today"


def test_html_only_inline_forward():
    msg = EmailMessage()
    msg["From"] = "yossi@fabrikam.example"
    msg["Subject"] = "Fwd: prize"
    msg.set_content(
        "<div>see below<br>---------- Forwarded message ---------<br>"
        "From: Prize Team &lt;win@prize.example&gt;<br>Subject: You won<br><br>"
        '<a href="https://prize.example/claim">Claim</a></div>',
        subtype="html",
    )
    sub = parse_submission(msg.as_bytes())
    assert sub.forward_type == "inline"
    assert sub.original.from_address == Address("Prize Team", "win@prize.example")
    assert FoundUrl("https://prize.example/claim", "html_href", "Claim") in sub.original.urls


def test_marker_without_from_line_is_not_a_forward():
    body = "Notes\n\n---------- Forwarded message ---------\nnothing useful here\n"
    sub = parse_submission(_outer(body).as_bytes())
    assert sub.forward_type == "none"


def test_inline_forward_subject_falls_back_to_outer_without_prefix():
    body = "---------- Forwarded message ---------\nFrom: a@b.example\n\nhello\n"
    msg = _outer(body)
    del msg["Subject"]
    msg["Subject"] = "Fwd: FW: Urgent wire transfer"
    sub = parse_submission(msg.as_bytes())
    assert sub.original.subject == "Urgent wire transfer"


def test_inline_forward_keeps_outer_attachments():
    msg = _outer("---------- Forwarded message ---------\nFrom: a@b.example\n\nsee file\n")
    msg.add_attachment(builder.INVOICE_PDF, maintype="application", subtype="pdf", filename="inv.pdf")
    sub = parse_submission(msg.as_bytes())
    (att,) = sub.original.attachments
    assert att.sha256 == hashlib.sha256(builder.INVOICE_PDF).hexdigest()


# --- not a forward ----------------------------------------------------------


def test_plain_email_is_not_a_forward():
    sub = parse_submission(load_fixture("plain.eml"))
    assert sub.forward_type == "none"
    assert sub.original.subject == "Lunch on Thursday"
    assert sub.notes
