"""Attachments analyzer.

Never opens, runs, renders, decompresses or saves an attachment. It reads
the name, the declared type and the bytes as data:
1. The name: dangerous extensions, double extensions ("invoice.pdf.exe"),
   hidden direction characters ("invoice[RTL]fdp.exe" shows as
   "invoiceexe.pdf").
2. The real type from magic bytes, against the name: an .pdf that is
   really a Windows program.
3. Archives, from the ZIP table of contents: dangerous files inside,
   password protection (which blinds every scanner, including ours).
4. Office files: macros and embedded objects. PDFs: JavaScript, launch
   actions, embedded files.
5. The SHA-256 against malware databases (only the hash is sent).
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass, field

from emailcheck.analyzers.file_types import (
    ARCHIVE_EXT,
    DISK_IMAGE_EXT,
    DOCUMENT_EXT,
    EXECUTABLE_EXT,
    EXECUTABLE_KINDS,
    EXPECTED_KIND,
    HTML_EXT,
    MACRO_OFFICE_EXT,
    ONENOTE_EXT,
    display_name,
    extensions,
    has_bidi_controls,
    list_zip,
    ole_has_macros,
    ooxml_features,
    pdf_keywords,
    sniff,
)
from emailcheck.intel.file_reputation import FileReputationSource
from emailcheck.models import Attachment, ParsedEmail
from emailcheck.signals import AnalyzerResult, Severity, Signal

ANALYZER = "attachments"
MAX_REPUTATION_LOOKUPS = 20

_PASSWORD_HINT_RE = re.compile(r"password|passcode|pwd|סיסמ", re.IGNORECASE)


@dataclass
class _Collector:
    signals: list[Signal] = field(default_factory=list)
    _seen: set[tuple[str, str]] = field(default_factory=set)

    def add(self, name: str, severity: Severity, explanation: str) -> None:
        if (name, explanation) not in self._seen:
            self._seen.add((name, explanation))
            self.signals.append(Signal(name, severity, explanation))


def analyze_attachments(
    email: ParsedEmail, *, reputation: Sequence[FileReputationSource] = ()
) -> AnalyzerResult:
    out = _Collector()
    body_mentions_password = bool(_PASSWORD_HINT_RE.search(email.text_body + " " + email.html_body))

    for attachment in email.attachments:
        label = f"'{display_name(attachment.filename)}'" if attachment.filename else (
            f"an unnamed {attachment.content_type} attachment")
        kind = sniff(attachment.content)
        _check_name(attachment, label, out)
        _check_content_type(attachment, kind, label, out)
        if kind == "zip":
            _check_zip(attachment, label, body_mentions_password, out)
        elif kind in ("rar", "7z", "cab"):
            out.add("attachment_archive_unscanned", "low",
                    f"{label} is a {kind.upper()} archive; its contents could not be checked.")
        elif kind == "ole" and ole_has_macros(attachment.content):
            out.add("attachment_macro_office", "high",
                    f"{label} is an Office document with macros, a common way to install malware.")
        elif kind == "pdf":
            _check_pdf(attachment.content, label, out)

    _check_reputation(email.attachments, reputation, out)
    return AnalyzerResult(analyzer=ANALYZER, status="analyzed", signals=out.signals)


# --- 1. names ---------------------------------------------------------------


def _check_name(attachment: Attachment, label: str, out: _Collector) -> None:
    name = attachment.filename
    if not name:
        return
    if has_bidi_controls(name):
        out.add("attachment_filename_bidi", "high",
                f"The file name {label} contains hidden direction characters that make it look "
                "like a different type of file.")
    exts = extensions(name)
    if not exts:
        return
    last = exts[-1]
    if len(exts) >= 2 and exts[-2] in DOCUMENT_EXT and (last in EXECUTABLE_EXT or last in DISK_IMAGE_EXT):
        out.add("attachment_double_extension", "high",
                f"{label} pretends to be a .{exts[-2]} file but is really a .{last} file.")
    if last in EXECUTABLE_EXT:
        out.add("attachment_executable", "high",
                f"{label} is a program or script (.{last}); opening it runs code on your computer.")
    elif last in DISK_IMAGE_EXT:
        out.add("attachment_disk_image", "high",
                f"{label} is a disk image (.{last}), often used to slip programs past security warnings.")
    elif last in HTML_EXT:
        out.add("attachment_html", "medium",
                f"{label} is a web page (.{last}); attached pages are often fake sign-in forms.")
    elif last in MACRO_OFFICE_EXT:
        out.add("attachment_macro_office", "high",
                f"{label} is a macro-enabled Office file (.{last}), a common way to install malware.")
    elif last in ONENOTE_EXT:
        out.add("attachment_onenote", "medium",
                f"{label} is a OneNote file, recently abused to hide malicious scripts.")


# --- 2. real type vs. name --------------------------------------------------


def _check_content_type(attachment: Attachment, kind: str, label: str, out: _Collector) -> None:
    exts = extensions(attachment.filename or "")
    last = exts[-1] if exts else ""
    if kind in EXECUTABLE_KINDS and last not in EXECUTABLE_EXT:
        out.add("attachment_executable_content", "high",
                f"{label} is really a program, whatever its name or type says.")
        return
    if kind in ("iso", "lnk") and last not in DISK_IMAGE_EXT | EXECUTABLE_EXT:
        out.add("attachment_executable_content", "high",
                f"{label} is really a {'disk image' if kind == 'iso' else 'Windows shortcut'}, "
                "whatever its name says.")
        return
    if kind in ("html", "svg") and last not in HTML_EXT:
        out.add("attachment_html", "medium",
                f"{label} is really a web page, whatever its name says.")
        return
    expected = EXPECTED_KIND.get(last)
    if expected and kind != "unknown" and kind not in expected:
        out.add("attachment_type_mismatch", "medium",
                f"{label} is named like a .{last} file, but its content is {kind.upper()}.")


# --- 3. archives ------------------------------------------------------------


def _inner_is_dangerous(name: str) -> str | None:
    exts = extensions(name.rsplit("/", 1)[-1])
    if not exts:
        return None
    last = exts[-1]
    if last in EXECUTABLE_EXT or last in DISK_IMAGE_EXT or last in MACRO_OFFICE_EXT or last in ONENOTE_EXT:
        return last
    return None


def _check_zip(attachment: Attachment, label: str, password_hint: bool, out: _Collector) -> None:
    listing = list_zip(attachment.content)
    if listing.error:
        out.add("attachment_archive_unreadable", "low",
                f"{label} looks like a ZIP archive but could not be read ({listing.error}).")
        return

    features = ooxml_features(listing.entries)
    is_office = any(e.name == "[Content_Types].xml" for e in listing.entries)
    if is_office:
        if "macros" in features:
            out.add("attachment_macro_office", "high",
                    f"{label} is an Office document with macros, a common way to install malware.")
        if features & {"embedded_object", "activex"}:
            out.add("attachment_office_embedded_object", "medium",
                    f"{label} contains an embedded object or ActiveX control that can run code.")
        return

    if any(e.encrypted for e in listing.entries):
        hint = " The email also mentions a password, a typical trick." if password_hint else ""
        out.add("attachment_encrypted_archive", "high",
                f"{label} is password-protected, which stops security scanners from looking inside.{hint}")
    for entry in listing.entries:
        inner = display_name(entry.name)
        if has_bidi_controls(entry.name):
            out.add("attachment_filename_bidi", "high",
                    f"'{inner}' inside {label} has hidden direction characters in its name.")
        dangerous = _inner_is_dangerous(entry.name)
        if dangerous:
            out.add("attachment_archive_dangerous_entry", "high",
                    f"{label} contains '{inner}', a .{dangerous} file that can run code.")
        elif extensions(entry.name) and extensions(entry.name)[-1] in ARCHIVE_EXT:
            out.add("attachment_nested_archive", "low",
                    f"{label} contains another archive ('{inner}'), which was not checked.")


# --- 4. PDF -----------------------------------------------------------------


def _check_pdf(data: bytes, label: str, out: _Collector) -> None:
    found = pdf_keywords(data)
    if found.get("JavaScript") or found.get("JS"):
        out.add("pdf_javascript", "high", f"{label} contains JavaScript, which PDFs rarely need.")
    if found.get("Launch"):
        out.add("pdf_launch_action", "high", f"{label} tries to launch a program when opened.")
    if found.get("EmbeddedFile"):
        out.add("pdf_embedded_file", "medium", f"{label} carries another file hidden inside it.")
    if found.get("OpenAction") or found.get("AA"):
        out.add("pdf_auto_action", "low", f"{label} runs an action automatically when opened.")
    if found.get("SubmitForm") or found.get("XFA"):
        out.add("pdf_form_submit", "medium", f"{label} contains a form that sends data out.")


# --- 5. reputation ----------------------------------------------------------


def _check_reputation(
    attachments: list[Attachment], sources: Sequence[FileReputationSource], out: _Collector
) -> None:
    if not sources:
        return
    seen: set[str] = set()
    for attachment in attachments:
        if attachment.sha256 in seen or attachment.size == 0:
            continue
        seen.add(attachment.sha256)
        if len(seen) > MAX_REPUTATION_LOOKUPS:
            break
        for source in sources:
            answer = source.check_sha256(attachment.sha256)
            if answer.status == "malicious":
                name = display_name(attachment.filename or attachment.sha256[:16])
                detail = f" ({answer.detail})" if answer.detail else ""
                out.add("attachment_known_malware", "high",
                        f"{source.name} knows '{name}' as malware{detail}.")
                break
