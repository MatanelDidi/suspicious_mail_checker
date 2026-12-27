"""Domain registration date interface."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Literal, Protocol

# ok        - registration date known
# not_found - the registry has no record (or does not support RDAP)
# error     - timeout, rate limit, bad response: we know nothing
AgeStatus = Literal["ok", "not_found", "error"]


@dataclass(frozen=True)
class DomainAgeAnswer:
    status: AgeStatus
    registered: datetime | None = None  # timezone-aware UTC
    error: str | None = None


class DomainAgeSource(Protocol):
    def registration_date(self, domain: str) -> DomainAgeAnswer:
        """Registration date of an organizational domain. Must not raise."""
        ...


class NoDomainAge:
    """Disabled source (offline mode)."""

    def registration_date(self, domain: str) -> DomainAgeAnswer:
        return DomainAgeAnswer(status="error", error="domain age lookups are disabled")
