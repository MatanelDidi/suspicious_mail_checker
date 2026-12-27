"""DnsResolver backed by dnspython (https://www.dnspython.org)."""

from __future__ import annotations

import dns.exception
import dns.resolver

from emailcheck.intel.dns import TxtAnswer


class DnsPythonResolver:
    def __init__(self, timeout: float = 3.0, nameservers: list[str] | None = None) -> None:
        self._resolver = dns.resolver.Resolver(configure=nameservers is None)
        if nameservers is not None:
            self._resolver.nameservers = nameservers
        self._resolver.lifetime = timeout

    def txt(self, name: str) -> TxtAnswer:
        try:
            answer = self._resolver.resolve(name, "TXT")
        except dns.resolver.NXDOMAIN:
            return TxtAnswer(status="nxdomain")
        except dns.resolver.NoAnswer:
            return TxtAnswer(status="no_records")
        except dns.exception.DNSException as exc:
            return TxtAnswer(status="error", error=type(exc).__name__)
        # A TXT record may be split into several <=255-byte strings; SPF
        # (RFC 7208 3.3) and DMARC join them with no separator.
        records = tuple(
            b"".join(rdata.strings).decode("utf-8", errors="replace") for rdata in answer
        )
        return TxtAnswer(status="ok", records=records)
