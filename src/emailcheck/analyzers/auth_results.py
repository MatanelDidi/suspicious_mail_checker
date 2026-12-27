"""Parse Authentication-Results headers (RFC 8601).

    Authentication-Results: mx.fabrikam.example;
        spf=pass smtp.mailfrom=contoso.example;
        dkim=pass header.d=contoso.example;
        dmarc=pass (p=REJECT) header.from=contoso.example

Trust: anyone can put an Authentication-Results header in an email they
send. Only headers whose authserv-id (the first token) names one of OUR
receiving servers mean anything. See select_trusted().
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

_COMMENT_RE = re.compile(r"\([^()]*\)")
_QUOTED_RE = re.compile(r'"([^"]*)"')
_METHOD_RE = re.compile(r"^([a-z0-9_-]+)(?:/\d+)?\s*=\s*([a-z0-9_-]+)\b(.*)$", re.IGNORECASE | re.DOTALL)
_PROPERTY_RE = re.compile(r"([a-z0-9_-]+\.[a-z0-9_-]+)\s*=\s*(\S+)", re.IGNORECASE)


@dataclass(frozen=True)
class MethodResult:
    method: str  # "spf", "dkim", "dmarc", ...
    result: str  # "pass", "fail", "softfail", "none", ...
    properties: dict[str, str] = field(default_factory=dict, hash=False, compare=False)


@dataclass(frozen=True)
class AuthResults:
    authserv_id: str
    results: tuple[MethodResult, ...]

    def for_method(self, method: str) -> list[MethodResult]:
        return [r for r in self.results if r.method == method]


def _strip_comments(value: str) -> str:
    # Comments may nest one level, e.g. "(a (b) c)"; two passes handle that.
    for _ in range(3):
        stripped = _COMMENT_RE.sub(" ", value)
        if stripped == value:
            break
        value = stripped
    return value


def parse_auth_results(value: str) -> AuthResults | None:
    """Parse one header value. Returns None if it is not parseable."""
    value = _QUOTED_RE.sub(lambda m: m.group(1).replace(";", ","), value)
    value = _strip_comments(value)
    parts = [p.strip() for p in value.split(";")]
    if not parts or not parts[0]:
        return None
    # "mx.example.com 1" -> authserv-id plus optional version
    authserv_id = parts[0].split()[0].lower()
    results = []
    for part in parts[1:]:
        match = _METHOD_RE.match(part)
        if not match:
            continue  # "none" (no checks ran) or junk
        method, result, rest = match.groups()
        properties = {k.lower(): v for k, v in _PROPERTY_RE.findall(rest)}
        results.append(MethodResult(method.lower(), result.lower(), properties))
    return AuthResults(authserv_id=authserv_id, results=tuple(results))


def select_trusted(
    header_values: list[str], trusted_ids: frozenset[str]
) -> tuple[AuthResults | None, int]:
    """Pick the Authentication-Results header to believe.

    Headers are in top-to-bottom order; the topmost was added last, by the
    server closest to us. With trusted_ids configured, the first header from
    a trusted server wins and all others are ignored. Without configuration,
    the topmost header is used (best effort).

    Returns (chosen header or None, number of headers ignored as untrusted).
    """
    parsed = [p for p in (parse_auth_results(v) for v in header_values) if p]
    if not trusted_ids:
        return (parsed[0], 0) if parsed else (None, 0)
    trusted = [p for p in parsed if p.authserv_id in trusted_ids]
    return (trusted[0] if trusted else None), len(parsed) - len(trusted)
