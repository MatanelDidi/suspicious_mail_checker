"""DNS TXT lookup interface.

Analyzers depend on DnsResolver only. The real implementation is in
dnspython_resolver.py; tests use a fake that replays recorded answers.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal, Protocol

# ok        - the name exists and has TXT records
# no_records - the name exists but has no TXT records
# nxdomain  - the name does not exist
# error     - timeout, SERVFAIL, lookups disabled, ...: we know nothing
TxtStatus = Literal["ok", "no_records", "nxdomain", "error"]


@dataclass(frozen=True)
class TxtAnswer:
    status: TxtStatus
    records: tuple[str, ...] = ()
    error: str | None = None


class DnsResolver(Protocol):
    def txt(self, name: str) -> TxtAnswer:
        """TXT records for a name. Must not raise: report failures as status."""
        ...


class OfflineResolver:
    """A resolver that answers nothing. Used with `--offline`."""

    def txt(self, name: str) -> TxtAnswer:
        return TxtAnswer(status="error", error="DNS lookups are disabled")
