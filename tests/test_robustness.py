"""Hostile and malformed input must degrade gracefully, never crash."""

from __future__ import annotations

import pytest

from emailcheck import parse_email, parse_submission
from emailcheck.parser import MAX_EMAIL_BYTES


def test_unknown_charset_falls_back_to_utf8():
    raw = (
        b"From: a@b.example\r\nSubject: x\r\n"
        b"Content-Type: text/plain; charset=x-no-such-charset\r\n\r\n"
        b"hello \xd7\xa9\xd7\x9c\xd7\x95\xd7\x9d\r\n"
    )
    assert parse_email(raw).text_body == "hello שלום\n"


def test_unknown_charset_in_encoded_word():
    raw = b"From: a@b.example\r\nSubject: =?x-bogus?B?aGVsbG8=?=\r\n\r\nbody\r\n"
    email = parse_email(raw)
    assert email.subject is not None  # decoded best-effort, no exception


def test_multipart_without_closing_boundary():
    raw = (
        b"From: a@b.example\r\nMIME-Version: 1.0\r\n"
        b'Content-Type: multipart/mixed; boundary="B"\r\n\r\n'
        b"--B\r\nContent-Type: text/plain\r\n\r\nfirst part\r\n"
    )
    email = parse_email(raw)
    assert "first part" in email.text_body
    assert email.defects  # the missing end boundary is reported


def test_multipart_without_boundary_parameter():
    raw = b"From: a@b.example\r\nContent-Type: multipart/mixed\r\n\r\njunk\r\n"
    email = parse_email(raw)
    assert email.defects


def test_garbage_bytes():
    email = parse_email(b"\x00\xff\xfe garbage \r\n\r\n\x80\x81")
    assert email.from_address is None
    sub = parse_submission(b"\x00\xff\xfe garbage \r\n\r\n\x80\x81")
    assert sub.forward_type == "none"


def test_empty_input():
    sub = parse_submission(b"")
    assert sub.forwarder is None
    assert sub.original.text_body == ""


def test_malformed_from_header():
    raw = b"From: <<<@@@>>> \"unterminated\r\nSubject: x\r\n\r\nbody\r\n"
    parse_email(raw)  # must not raise


def test_bad_base64_attachment():
    raw = (
        b"From: a@b.example\r\nMIME-Version: 1.0\r\n"
        b'Content-Type: multipart/mixed; boundary="B"\r\n\r\n'
        b"--B\r\nContent-Type: application/pdf\r\n"
        b'Content-Disposition: attachment; filename="x.pdf"\r\n'
        b"Content-Transfer-Encoding: base64\r\n\r\n!!!not base64!!!\r\n--B--\r\n"
    )
    (att,) = parse_email(raw).attachments
    assert att.filename == "x.pdf"
    assert len(att.sha256) == 64


def test_display_name_with_bidi_override_is_kept_raw():
    """Pseudo-headers strip bidi marks, real headers keep them for analysis."""
    raw = "From: =?utf-8?b?{}?= <x@evil.example>\r\n\r\nhi\r\n"
    import base64

    name = "\u202eLAPYAP"  # renders as "PAYPAL" right-to-left
    raw = raw.format(base64.b64encode(name.encode()).decode()).encode()
    assert parse_email(raw).from_address.display_name == name


def test_raw_utf8_headers_rfc6532():
    raw = 'From: "PAY\u200bPAL שירות" <x@evil.example>\r\nSubject: שלום\r\n\r\nb'.encode()
    email = parse_email(raw)
    assert email.from_address.display_name == "PAY\u200bPAL שירות"
    assert email.subject == "שלום"


def test_oversized_input_is_rejected():
    with pytest.raises(ValueError):
        parse_email(b"x" * (MAX_EMAIL_BYTES + 1))
