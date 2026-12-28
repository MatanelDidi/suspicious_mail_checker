"""Static file inspection: bytes are read as data, nothing more.

Nothing here executes, renders, decompresses or writes a file. ZIP files
are inspected through their central directory (the table of contents at
the end), which lists names and flags without inflating any content, so a
zip bomb costs nothing. PDF and OLE checks are byte searches.
"""

from __future__ import annotations

import io
import re
import zipfile
from dataclasses import dataclass

# --- file names -------------------------------------------------------------

EXECUTABLE_EXT = frozenset({
    "exe", "scr", "com", "pif", "bat", "cmd", "ps1", "psm1", "vbs", "vbe", "js", "jse",
    "wsf", "wsh", "hta", "msi", "msp", "msix", "appx", "appxbundle", "lnk", "jar", "cpl",
    "reg", "inf", "scf", "dll", "sys", "gadget", "application", "chm", "url", "xll",
})
DISK_IMAGE_EXT = frozenset({"iso", "img", "vhd", "vhdx"})
HTML_EXT = frozenset({"html", "htm", "shtml", "xhtml", "svg", "mht", "mhtml"})
MACRO_OFFICE_EXT = frozenset({"docm", "dotm", "xlsm", "xltm", "xlam", "pptm", "potm", "ppam", "sldm"})
ONENOTE_EXT = frozenset({"one", "onepkg"})
ARCHIVE_EXT = frozenset({"zip", "rar", "7z", "gz", "tgz", "tar", "cab", "arj", "ace", "bz2", "xz", "z"})
# Extensions that make "name.<this>.exe" look like a harmless document.
DOCUMENT_EXT = frozenset({
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "rtf", "csv", "jpg",
    "jpeg", "png", "gif", "zip", "mp3", "mp4", "odt",
})

_BIDI_RE = re.compile("[\u202a-\u202e\u2066-\u2069\u200e\u200f]")


def has_bidi_controls(name: str) -> bool:
    return bool(_BIDI_RE.search(name))


def display_name(name: str) -> str:
    """A file name safe to show: direction controls made visible."""
    return _BIDI_RE.sub("[RTL]", name)


def extensions(name: str) -> list[str]:
    """Lower-case extensions, last one last. Windows ignores trailing dots
    and spaces, so "evil.exe. " counts as "exe"."""
    name = _BIDI_RE.sub("", name).strip().rstrip(". ").lower()
    parts = [p.strip() for p in name.split(".")]
    return [p for p in parts[1:] if p]


# --- magic bytes ------------------------------------------------------------

_ONENOTE_GUID = bytes.fromhex("e4525c7b8cd8a74daeb15378d02996d3")
_LNK_HEADER = bytes.fromhex("4c0000000114020000000000c000000000000046")

EXECUTABLE_KINDS = frozenset({"pe", "elf", "macho"})


def sniff(data: bytes) -> str:
    """Guess the real file type from content, ignoring name and headers."""
    if data.startswith(b"MZ"):
        return "pe"
    if data.startswith(b"\x7fELF"):
        return "elf"
    if data[:4] in (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe"):
        return "macho"
    if data.startswith(_LNK_HEADER):
        return "lnk"
    if data.startswith(b"%PDF"):
        return "pdf"
    if data.startswith((b"PK\x03\x04", b"PK\x05\x06")):
        return "zip"
    if data.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        return "ole"  # legacy Office, MSI, Outlook .msg
    if data.startswith(_ONENOTE_GUID):
        return "onenote"
    if data.startswith(b"Rar!\x1a\x07"):
        return "rar"
    if data.startswith(b"7z\xbc\xaf\x27\x1c"):
        return "7z"
    if data.startswith(b"\x1f\x8b"):
        return "gzip"
    if data.startswith(b"MSCF"):
        return "cab"
    if len(data) >= 0x8006 and data[0x8001:0x8006] == b"CD001":
        return "iso"
    if data.startswith(b"{\\rt"):
        return "rtf"
    if data.startswith(b"\x89PNG"):
        return "png"
    if data.startswith(b"\xff\xd8\xff"):
        return "jpeg"
    if data.startswith((b"GIF87a", b"GIF89a")):
        return "gif"
    # Readers accept junk before "%PDF-" (up to 1 KB). Checked after every
    # container format, so a ZIP that stores a PDF is still a ZIP.
    if b"%PDF-" in data[:1024]:
        return "pdf"
    head = data[:2048].lstrip(b"\xef\xbb\xbf \t\r\n").lower()
    if b"<svg" in head:
        return "svg"
    if head.startswith((b"<!doctype html", b"<html", b"<head", b"<body", b"<script", b"<meta", b"<form")):
        return "html"
    return "unknown"


# What content each extension should have. Extensions not listed here are
# not compared (plain text, CSV, and so on have no magic bytes).
EXPECTED_KIND = {
    "pdf": {"pdf"},
    "doc": {"ole"}, "xls": {"ole"}, "ppt": {"ole"}, "msg": {"ole"},
    "docx": {"zip"}, "xlsx": {"zip"}, "pptx": {"zip"}, "docm": {"zip"}, "xlsm": {"zip"},
    "pptm": {"zip"}, "odt": {"zip"}, "zip": {"zip"},
    "rar": {"rar"}, "7z": {"7z"}, "gz": {"gzip"}, "tgz": {"gzip"},
    "png": {"png"}, "jpg": {"jpeg"}, "jpeg": {"jpeg"}, "gif": {"gif"},
    "rtf": {"rtf"}, "iso": {"iso"}, "one": {"onenote"}, "lnk": {"lnk"},
    "exe": {"pe"}, "dll": {"pe"}, "scr": {"pe"}, "cab": {"cab"},
    "html": {"html", "svg"}, "htm": {"html", "svg"}, "svg": {"svg"},
}


# --- ZIP (central directory only) -------------------------------------------

MAX_ZIP_ENTRIES = 1000


@dataclass(frozen=True)
class ZipEntry:
    name: str
    encrypted: bool
    size: int  # declared uncompressed size, never verified by inflating


@dataclass(frozen=True)
class ZipListing:
    entries: tuple[ZipEntry, ...]
    total: int
    error: str | None = None


def list_zip(data: bytes) -> ZipListing:
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            infos = archive.infolist()
    except (zipfile.BadZipFile, zipfile.LargeZipFile, ValueError, EOFError, OSError) as exc:
        return ZipListing(entries=(), total=0, error=type(exc).__name__)
    entries = tuple(
        ZipEntry(name=info.filename, encrypted=bool(info.flag_bits & 0x1), size=info.file_size)
        for info in infos[:MAX_ZIP_ENTRIES]
    )
    return ZipListing(entries=entries, total=len(infos))


def ooxml_features(entries: tuple[ZipEntry, ...]) -> set[str]:
    """Office Open XML parts that matter, from the ZIP listing alone."""
    features = set()
    for entry in entries:
        name = entry.name.lower()
        if name.endswith("vbaproject.bin"):
            features.add("macros")
        if "/embeddings/" in name and ("oleobject" in name or name.endswith(".bin")):
            features.add("embedded_object")
        if name.startswith("activex/") or "/activex/" in name:
            features.add("activex")
    return features


# --- legacy Office (OLE) ----------------------------------------------------

_VBA_MARKERS = ("_VBA_PROJECT".encode("utf-16-le"), "VBA".encode("utf-16-le") + b"\x00\x00")


def ole_has_macros(data: bytes) -> bool:
    """OLE directory entries are UTF-16 names; VBA storage has fixed names."""
    return any(marker in data for marker in _VBA_MARKERS)


# --- PDF --------------------------------------------------------------------

_PDF_NAME_RE = re.compile(rb"/([A-Za-z0-9#]{2,40})")
_PDF_HEX_ESCAPE_RE = re.compile(rb"#([0-9A-Fa-f]{2})")
PDF_KEYWORDS = frozenset({"JavaScript", "JS", "OpenAction", "AA", "Launch", "EmbeddedFile", "URI",
                          "SubmitForm", "RichMedia", "XFA"})


def pdf_keywords(data: bytes) -> dict[str, int]:
    """Count risky PDF name objects. "/J#61vaScript" counts as JavaScript.

    Limitation: names inside compressed object streams are not seen, since
    that would mean decompressing the file.
    """
    counts: dict[str, int] = {}
    for match in _PDF_NAME_RE.finditer(data):
        raw = match.group(1)
        name = _PDF_HEX_ESCAPE_RE.sub(lambda m: bytes([int(m.group(1), 16)]), raw)
        text = name.decode("latin-1")
        if text in PDF_KEYWORDS:
            counts[text] = counts.get(text, 0) + 1
    return counts
