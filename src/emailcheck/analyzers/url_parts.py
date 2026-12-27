"""Split a URL string into the parts a browser would use. Strings only.

Attackers rely on the gap between how a URL looks and how a browser reads
it, so this module follows browser rules where they differ from the RFC:
"\\" counts as "/" in http(s) URLs, and hosts like "3232235777" or
"0xC0.0xA8.1.1" are IPv4 addresses.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import urlsplit

WEB_SCHEMES = frozenset({"http", "https", "ftp"})
DANGEROUS_SCHEMES = frozenset({"javascript", "data", "vbscript", "file"})

_OBFUSCATED_IPV4_RE = re.compile(r"^(?:0x[0-9a-f]+|\d+)(?:\.(?:0x[0-9a-f]+|\d+)){0,3}$", re.IGNORECASE)
_SCHEME_RE = re.compile(r"^([a-z][a-z0-9+.-]*):", re.IGNORECASE)


@dataclass(frozen=True)
class UrlParts:
    original: str
    scheme: str  # lower-case; "" if none could be found
    host: str  # lower-case, as written (may be punycode or Unicode)
    host_unicode: str  # punycode labels decoded, for display and script checks
    userinfo: str | None  # the part before "@" in the authority, if any
    ip: str | None  # normalized IP if the host is an IP address
    ip_obfuscated: bool  # IP written in decimal/hex/octal/short form

    @property
    def is_web(self) -> bool:
        return self.scheme in WEB_SCHEMES and bool(self.host)


def _parse_obfuscated_ipv4(host: str) -> str | None:
    """inet_aton rules: "3232235777", "0xC0.0xA8.0x1.1", "192.168.257"."""
    if not _OBFUSCATED_IPV4_RE.match(host):
        return None
    try:
        parts = [int(p, 16) if p.lower().startswith("0x") else int(p, 8) if len(p) > 1 and p.startswith("0") else int(p)
                 for p in host.split(".")]
    except ValueError:
        return None
    # The last part fills all remaining bytes.
    *head, last = parts
    if any(p > 255 for p in head) or last >= 256 ** (4 - len(head)):
        return None
    value = 0
    for p in head:
        value = value * 256 + p
    value = value * 256 ** (4 - len(head)) + last
    return str(ipaddress.IPv4Address(value))


def _to_unicode(host: str) -> str:
    labels = []
    for label in host.split("."):
        if label.startswith("xn--"):
            try:
                label = label.encode("ascii").decode("idna")
            except (UnicodeError, ValueError):
                pass
        labels.append(label)
    return ".".join(labels)


def split_url(url: str) -> UrlParts:
    text = url.strip()
    lowered = text.lower()
    if lowered.startswith("www."):
        text = "http://" + text
    elif text.startswith("//"):
        text = "http:" + text

    scheme_match = _SCHEME_RE.match(text)
    scheme = scheme_match.group(1).lower() if scheme_match else ""
    if scheme in ("http", "https"):
        text = text.replace("\\", "/")  # browsers do this, urlsplit does not

    host = ""
    userinfo = None
    if scheme in WEB_SCHEMES:
        try:
            parts = urlsplit(text)
            netloc = parts.netloc
            if "@" in netloc:
                userinfo = netloc.rpartition("@")[0]
            host = (parts.hostname or "").rstrip(".").lower()
        except ValueError:  # e.g. invalid IPv6 literal
            host = ""

    ip = None
    obfuscated = False
    if host:
        try:
            ip = str(ipaddress.ip_address(host))
        except ValueError:
            ip = _parse_obfuscated_ipv4(host)
            obfuscated = ip is not None

    return UrlParts(
        original=url,
        scheme=scheme,
        host=host,
        host_unicode=_to_unicode(host),
        userinfo=userinfo,
        ip=ip,
        ip_obfuscated=obfuscated,
    )


def defang(text: str) -> str:
    """Make a URL or domain unclickable for a human-readable report:
    "http://evil.example/x" -> "hxxp://evil[.]example/x"."""
    text = re.sub(r"^http", "hxxp", text, flags=re.IGNORECASE)
    text = re.sub(r"^ftp", "fxp", text, flags=re.IGNORECASE)
    scheme, sep, rest = text.partition("://")
    if not sep:
        return text.replace(".", "[.]")
    authority, slash, path = rest.partition("/")
    return f"{scheme}://{authority.replace('.', '[.]')}{slash}{path}"
