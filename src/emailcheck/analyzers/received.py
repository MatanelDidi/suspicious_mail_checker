"""Parse Received headers to find which server handed the email to us.

Each server that relays an email adds a Received header ON TOP:

    Received: from smtp.mailer.example (smtp.mailer.example [198.51.100.77])
            by mx.fabrikam.example with ESMTP id ...

Only headers added by our own servers are trustworthy: everything below them
was written by the sender's side and can be invented. So the interesting
header is the one where OUR boundary server ("by mx.fabrikam.example")
records the host that connected to it ("from ...").
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass

_FROM_RE = re.compile(r"\bfrom\s+(\S+)(?:\s*\(([^)]*)\))?", re.IGNORECASE)
_BY_RE = re.compile(r"\bby\s+([^\s;()]+)", re.IGNORECASE)
_IP_RE = re.compile(r"\[(?:IPv6:)?([0-9a-fA-F.:]+)\]")
_HOSTNAME_RE = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]*\.?$", re.I)


@dataclass(frozen=True)
class ReceivedHop:
    raw: str
    helo: str | None  # what the connecting host claimed to be (unverified)
    reverse_dns: str | None  # name the receiving server found for the IP
    ip: str | None
    by: str | None  # the server that added this header


def _hostname(token: str) -> str | None:
    token = token.strip().rstrip(".")
    return token.lower() if _HOSTNAME_RE.match(token) else None


def _ip(token: str) -> str | None:
    try:
        return str(ipaddress.ip_address(token))
    except ValueError:
        return None


def parse_received(value: str) -> ReceivedHop:
    helo = reverse_dns = ip = None
    from_match = _FROM_RE.search(value)
    if from_match:
        helo = _hostname(from_match.group(1)) or from_match.group(1).strip("[]").lower()
        inside = from_match.group(2) or ""
        ip_match = _IP_RE.search(inside)
        if ip_match:
            ip = _ip(ip_match.group(1))
        # Postfix/Gmail style: "(rdns.name [1.2.3.4])"; Exchange: "(1.2.3.4)"
        for token in re.split(r"[\s\[\]]+", inside):
            if ip is None and _ip(token):
                ip = _ip(token)
            elif reverse_dns is None and _hostname(token) and token.lower() != "unknown":
                reverse_dns = _hostname(token)
        if not inside and ip is None:
            ip = _ip(from_match.group(1).strip("[]"))
    by_match = _BY_RE.search(value)
    by = _hostname(by_match.group(1)) if by_match else None
    return ReceivedHop(raw=value, helo=helo, reverse_dns=reverse_dns, ip=ip, by=by)


def boundary_hop(header_values: list[str], internal_hosts: frozenset[str]) -> ReceivedHop | None:
    """The hop where an external host handed the email to our infrastructure.

    With internal_hosts configured: the topmost Received added by one of our
    hosts whose "from" host is NOT one of ours. Without configuration: the
    topmost Received (best effort).
    """
    hops = [parse_received(v) for v in header_values]
    if not hops:
        return None
    if not internal_hosts:
        return hops[0]
    for hop in hops:
        if hop.by in internal_hosts and hop.reverse_dns not in internal_hosts:
            return hop
    return None
