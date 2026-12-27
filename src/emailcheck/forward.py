"""Recover the original suspicious email from what the employee forwarded.

Two cases:
(a) Forward as attachment: the original is a message/rfc822 part (or an
    attached .eml file). Its headers arrive intact, so every header and
    authentication check can run.
(b) Inline forward: the mail client pasted the original into the body,
    below a marker line such as "---------- Forwarded message ---------".
    Only a few pseudo-headers survive (From, Date, Subject, To), so the
    result is flagged headers_unavailable.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from html.parser import HTMLParser

from emailcheck.models import Address, ParsedEmail, Submission
from emailcheck.parser import (
    addresses_from_value,
    iter_leaf_parts,
    message_from_bytes,
    parse_addresses,
    parse_message,
    part_bytes,
    safe_filename,
)
from emailcheck.urls import dedupe, find_html_urls, find_text_urls

# Lines that start a forwarded block, in the clients and languages we expect.
_MARKER_RE = re.compile(
    r"""^[ \t>]*(?:
        -{2,}\s*(?:Forwarded\ message|Original\ Message
                  |הודעה\ שהועברה|הודעה\ מקורית)\s*-{2,}
      | Begin\ forwarded\ message:
      | _{10,}
    )[ \t]*$""",
    re.MULTILINE | re.IGNORECASE | re.VERBOSE,
)

# "From: x", "**From:** x" (Outlook rendered as text), "> From: x"
_PSEUDO_HEADER_RE = re.compile(r"^[ \t>]*\*{0,2}([^:\n*]{1,20}?)\*{0,2}:\*{0,2}[ \t]*(.*)$")

_PSEUDO_HEADER_KEYS = {
    "from": "From",
    "מאת": "From",
    "date": "Date",
    "sent": "Date",
    "תאריך": "Date",
    "נשלח": "Date",
    "subject": "Subject",
    "נושא": "Subject",
    "to": "To",
    "אל": "To",
    "cc": "Cc",
    "עותק": "Cc",
    "reply-to": "Reply-To",
}

# Direction marks that clients wrap around Hebrew names in forwarded text.
_BIDI_MARKS_RE = re.compile("[\u200e\u200f\u202a-\u202e\u2066-\u2069]")
_MAILTO_RE = re.compile(r"\[mailto:([^\]\s]+)\]", re.IGNORECASE)
_SUBJECT_PREFIX_RE = re.compile(r"^\s*(?:(?:fwd?|fw|tr|wg|הועבר)\s*:\s*)+", re.IGNORECASE)


@dataclass
class _InlineBlock:
    note: str
    headers: list[tuple[str, str]]
    body: str


def parse_submission(raw: bytes) -> Submission:
    """Parse what an employee sent and locate the original suspicious email."""
    outer_msg = message_from_bytes(raw)
    forwarder_list = parse_addresses(outer_msg, "From")
    forwarder = forwarder_list[0] if forwarder_list else None
    notes: list[str] = []

    # (a) Forward as attachment
    attached = _attached_emails(outer_msg, notes)
    if attached:
        if len(attached) > 1:
            notes.append(f"{len(attached)} attached emails found; analyzing the first one.")
        return Submission(
            forwarder=forwarder,
            forward_type="attachment",
            original=parse_message(attached[0]),
            notes=notes,
        )

    outer = parse_message(outer_msg)

    # (b) Inline forward
    text = outer.text_body or html_to_text(outer.html_body)
    block = _find_inline_block(text)
    if block is not None:
        notes.append(
            "Inline forward: original headers are not available. "
            "HTML body, links and attachments come from the forwarding message."
        )
        return Submission(
            forwarder=forwarder,
            forward_type="inline",
            original=_original_from_inline(block, outer),
            forwarder_note=block.note,
            notes=notes,
        )

    notes.append("No forwarded email found; analyzing the submitted message itself.")
    return Submission(forwarder=forwarder, forward_type="none", original=outer, notes=notes)


# --- (a) attached emails ----------------------------------------------------


def _attached_emails(msg, notes: list[str]) -> list:
    found = []
    for part in iter_leaf_parts(msg):
        ctype = part.get_content_type()
        filename = (safe_filename(part) or "").lower()
        if ctype == "message/rfc822":
            payload = part.get_payload()
            cte = str(part.get("Content-Transfer-Encoding", "")).strip().lower()
            if isinstance(payload, list) and payload and cte not in ("base64", "quoted-printable"):
                found.append(payload[0])  # the normal case: already parsed
            else:
                # Transfer-encoded message/rfc822 (forbidden by RFC 2046 but
                # seen in practice): decode first, then parse.
                found.append(message_from_bytes(part_bytes(part)))
        elif filename.endswith(".eml"):
            found.append(message_from_bytes(part_bytes(part)))
        elif filename.endswith(".msg"):
            notes.append(
                f"Attachment {filename!r} looks like an Outlook .msg file, "
                "which is not supported; ask the sender to forward as .eml."
            )
    return found


# --- (b) inline forwards ----------------------------------------------------


def _find_inline_block(text: str) -> _InlineBlock | None:
    for marker in _MARKER_RE.finditer(text):
        lines = text[marker.end() :].splitlines()
        headers: list[tuple[str, str]] = []
        index = 0
        while index < len(lines) and not lines[index].strip() and not headers:
            index += 1  # blank lines between the marker and the headers
        while index < len(lines):
            line = _BIDI_MARKS_RE.sub("", lines[index])
            match = _PSEUDO_HEADER_RE.match(line)
            key = _PSEUDO_HEADER_KEYS.get(match.group(1).strip().lower()) if match else None
            if key is None:
                break
            headers.append((key, match.group(2).strip()))
            index += 1
        if any(name == "From" for name, _ in headers):
            body = "\n".join(lines[index:]).strip("\n")
            note = text[: marker.start()].strip()
            return _InlineBlock(note=note, headers=headers, body=body)
    return None


def _first(headers: list[tuple[str, str]], name: str) -> str | None:
    return next((value for key, value in headers if key == name), None)


def _addresses(headers: list[tuple[str, str]], name: str) -> list[Address]:
    value = _first(headers, name)
    if not value:
        return []
    return addresses_from_value(_MAILTO_RE.sub(r"<\1>", value), name)


def _original_from_inline(block: _InlineBlock, outer: ParsedEmail) -> ParsedEmail:
    subject = _first(block.headers, "Subject")
    if subject is None and outer.subject:
        subject = _SUBJECT_PREFIX_RE.sub("", outer.subject)
    from_list = _addresses(block.headers, "From")
    urls = find_text_urls(block.body) + find_html_urls(outer.html_body)
    return ParsedEmail(
        headers=block.headers,
        from_address=from_list[0] if from_list else None,
        reply_to=_addresses(block.headers, "Reply-To"),
        to=_addresses(block.headers, "To"),
        cc=_addresses(block.headers, "Cc"),
        subject=subject,
        date=_first(block.headers, "Date"),
        message_id=None,
        text_body=block.body,
        html_body=outer.html_body,
        urls=dedupe(urls),
        attachments=outer.attachments,
        headers_unavailable=True,
        defects=outer.defects,
    )


class _TextExtractor(HTMLParser):
    _BREAK_TAGS = {"br", "p", "div", "tr", "li", "blockquote", "h1", "h2", "h3", "table"}

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.chunks: list[str] = []
        self._skip = 0

    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style"):
            self._skip += 1
        elif tag in self._BREAK_TAGS:
            self.chunks.append("\n")

    def handle_endtag(self, tag):
        if tag in ("script", "style") and self._skip:
            self._skip -= 1
        elif tag in self._BREAK_TAGS:
            self.chunks.append("\n")

    def handle_data(self, data):
        if not self._skip:
            self.chunks.append(data)


def html_to_text(html: str) -> str:
    """Rough visible text of an HTML body, for finding inline forwards."""
    if not html:
        return ""
    extractor = _TextExtractor()
    try:
        extractor.feed(html)
        extractor.close()
    except Exception:  # noqa: BLE001
        pass
    lines = (line.strip() for line in "".join(extractor.chunks).splitlines())
    return "\n".join(lines)
