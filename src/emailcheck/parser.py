"""Turn raw email bytes into a ParsedEmail.

Security rules for this module:
- No network access. URLs are extracted as strings, never resolved.
- Nothing is written to disk. Attachments are hashed in memory and dropped.
- Every input is hostile: malformed MIME, unknown charsets and broken
  headers must degrade to "best effort" output, never to an exception.
"""

from __future__ import annotations

import base64
import email
import hashlib
import quopri
import re
from collections.abc import Iterator
from email import policy
from email.header import decode_header, make_header
from email.message import EmailMessage, Message
from email.utils import getaddresses

from emailcheck.models import Address, Attachment, ParsedEmail
from emailcheck.urls import dedupe, find_html_urls, find_text_urls

MAX_EMAIL_BYTES = 25 * 1024 * 1024  # larger than most providers accept

# Charset labels seen in real mail that Python's codec registry lacks.
_CHARSET_ALIASES = {
    "iso-8859-8-i": "iso-8859-8",  # Hebrew, "logical" order (very common)
    "iso-8859-8-e": "iso-8859-8",  # Hebrew, "explicit" order
    "visual": "iso-8859-8",
    "ks_c_5601-1987": "cp949",
    "unicode-1-1-utf-7": "utf-7",
}

_FOLDING_RE = re.compile(r"\r?\n[ \t]+")
# Charset inside an RFC 2047 encoded-word: =?charset[*lang]?B|Q?...?=
_ENCODED_WORD_CHARSET_RE = re.compile(r"=\?([^?*]+)((?:\*[^?]*)?)\?([bBqQ])\?")


def _fix_encoded_word_charsets(raw: str) -> str:
    """Rewrite charset labels Python cannot decode (e.g. iso-8859-8-i)."""

    def replace(match: re.Match[str]) -> str:
        charset = _CHARSET_ALIASES.get(match.group(1).lower(), match.group(1))
        return f"=?{charset}{match.group(2)}?{match.group(3)}?"

    return _ENCODED_WORD_CHARSET_RE.sub(replace, raw) if "=?" in raw else raw


_SURROGATE_RE = re.compile("[\udc80-\udcff]")


def _unescape_raw_utf8(value: str) -> str:
    """Recover raw UTF-8 header bytes (RFC 6532) from surrogate escapes.

    The stdlib reads header bytes as ASCII and keeps any 8-bit byte as a
    lone surrogate ("\\udce2"). Turn those back into real characters, so a
    hidden U+200B in a display name is seen as U+200B.
    """
    if not _SURROGATE_RE.search(value):
        return value
    return value.encode("utf-8", errors="surrogateescape").decode("utf-8", errors="replace")


def _clean_raw_header(raw: str) -> str:
    return _fix_encoded_word_charsets(_unescape_raw_utf8(raw))


def message_from_bytes(raw: bytes) -> EmailMessage:
    if len(raw) > MAX_EMAIL_BYTES:
        raise ValueError(f"email is {len(raw)} bytes; limit is {MAX_EMAIL_BYTES}")
    return email.message_from_bytes(raw, policy=policy.default)  # type: ignore[return-value]


def parse_email(raw: bytes) -> ParsedEmail:
    """Parse one email as-is (no forward detection)."""
    return parse_message(message_from_bytes(raw))


def parse_message(msg: Message) -> ParsedEmail:
    text_parts: list[str] = []
    html_parts: list[str] = []
    attachments: list[Attachment] = []

    for part in iter_leaf_parts(msg):
        if _is_body_part(part):
            content = decode_text_part(part)
            if part.get_content_type() == "text/html":
                html_parts.append(content)
            else:
                text_parts.append(content)
        else:
            attachments.append(_attachment_info(part))

    text_body = "\n".join(text_parts)
    html_body = "\n".join(html_parts)
    from_list = parse_addresses(msg, "From")

    return ParsedEmail(
        headers=decoded_headers(msg),
        from_address=from_list[0] if from_list else None,
        reply_to=parse_addresses(msg, "Reply-To"),
        to=parse_addresses(msg, "To"),
        cc=parse_addresses(msg, "Cc"),
        subject=header_value(msg, "Subject"),
        date=header_value(msg, "Date"),
        message_id=header_value(msg, "Message-ID"),
        text_body=text_body,
        html_body=html_body,
        urls=dedupe(find_text_urls(text_body) + find_html_urls(html_body)),
        attachments=attachments,
        defects=_collect_defects(msg),
    )


# --- MIME structure ---------------------------------------------------------


def iter_leaf_parts(msg: Message) -> Iterator[Message]:
    """Yield non-multipart parts, depth first.

    Unlike Message.walk(), this does NOT descend into attached emails
    (message/rfc822): an attached email is one attachment of this message,
    and its own parts belong to it, not to us.
    """
    if msg.get_content_maintype() == "multipart":
        payload = msg.get_payload()
        if isinstance(payload, list):
            for sub in payload:
                yield from iter_leaf_parts(sub)
        # A multipart with a string payload is broken; the defect is
        # recorded by the stdlib and picked up by _collect_defects.
        return
    yield msg


def _is_body_part(part: Message) -> bool:
    if part.get_content_type() not in ("text/plain", "text/html"):
        return False
    if part.get_content_disposition() == "attachment":
        return False
    return safe_filename(part) is None


def safe_filename(part: Message) -> str | None:
    try:
        name = part.get_filename()
    except Exception:  # noqa: BLE001 - malformed RFC 2231 parameters
        return None
    return str(name) if name else None


def part_bytes(part: Message) -> bytes:
    """Transfer-decoded payload of a leaf part, in memory only."""
    try:
        payload = part.get_payload()
        if isinstance(payload, list):
            if not payload:
                return b""
            cte = str(part.get("Content-Transfer-Encoding", "")).strip().lower()
            if cte in ("base64", "quoted-printable"):
                # RFC 2046 forbids encoding message/rfc822, but some clients
                # do it; the stdlib then "parses" the encoded text as an
                # email with no headers. Decode the text ourselves.
                encoded = payload[0].as_bytes()
                if cte == "base64":
                    return base64.b64decode(encoded, validate=False)
                return quopri.decodestring(encoded)
            # message/rfc822 parsed as a nested message: re-serialize it.
            return payload[0].as_bytes()
        data = part.get_payload(decode=True)
        return data if isinstance(data, bytes) else b""
    except Exception:  # noqa: BLE001
        return b""


def _attachment_info(part: Message) -> Attachment:
    data = part_bytes(part)
    return Attachment(
        filename=safe_filename(part),
        content_type=part.get_content_type(),
        size=len(data),
        sha256=hashlib.sha256(data).hexdigest(),
        disposition=part.get_content_disposition(),
        content=data,
    )


def decode_text_part(part: Message) -> str:
    """Decoded text of a body part, with line endings normalized to \\n."""
    return _normalize_newlines(_decode_text(part))


def _normalize_newlines(text: str) -> str:
    return text.replace("\r\n", "\n").replace("\r", "\n")


def _decode_text(part: Message) -> str:
    try:
        return part.get_content()  # type: ignore[attr-defined]
    except Exception:  # noqa: BLE001 - unknown charset, bad encoding, ...
        pass
    data = part.get_payload(decode=True)
    if not isinstance(data, bytes):
        return ""
    charset = (part.get_content_charset() or "utf-8").lower()
    charset = _CHARSET_ALIASES.get(charset, charset)
    try:
        return data.decode(charset, errors="replace")
    except LookupError:
        return data.decode("utf-8", errors="replace")


def _collect_defects(msg: Message) -> list[str]:
    names: list[str] = []
    for part in msg.walk():
        for defect in part.defects:
            name = type(defect).__name__
            if name not in names:
                names.append(name)
    return names


# --- Headers ----------------------------------------------------------------


def decode_header_value(name: str, raw: str) -> str:
    """Decode RFC 2047 encoded-words and unfold, without ever raising."""
    raw = _clean_raw_header(raw)
    try:
        return str(policy.default.header_fetch_parse(name, raw))
    except Exception:  # noqa: BLE001
        pass
    try:
        return _FOLDING_RE.sub(" ", str(make_header(decode_header(raw))))
    except Exception:  # noqa: BLE001
        return _FOLDING_RE.sub(" ", raw)


def _raw_values(msg: Message, name: str) -> list[str]:
    lname = name.lower()
    return [str(v) for k, v in msg.raw_items() if k.lower() == lname]  # type: ignore[attr-defined]


def decoded_headers(msg: Message) -> list[tuple[str, str]]:
    return [
        (name, decode_header_value(name, str(raw)))
        for name, raw in msg.raw_items()  # type: ignore[attr-defined]
    ]


def header_value(msg: Message, name: str) -> str | None:
    """First value of a header, decoded, or None."""
    values = _raw_values(msg, name)
    return decode_header_value(name, values[0]) if values else None


def addresses_from_value(value: str, header_name: str = "To") -> list[Address]:
    """Parse an address-list header value (raw or already decoded)."""
    value = _clean_raw_header(value)
    try:
        header = policy.default.header_fetch_parse(header_name, value)
        parsed = getattr(header, "addresses", None)
        if parsed is not None:
            return [Address(a.display_name, a.addr_spec) for a in parsed]
    except Exception:  # noqa: BLE001
        pass
    decoded = decode_header_value(header_name, value)
    return [Address(n, a) for n, a in getaddresses([decoded]) if n or a]


def parse_addresses(msg: Message, name: str) -> list[Address]:
    result: list[Address] = []
    for raw in _raw_values(msg, name):
        result.extend(addresses_from_value(raw, name))
    return result
