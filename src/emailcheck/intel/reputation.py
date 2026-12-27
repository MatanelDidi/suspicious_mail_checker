"""URL reputation interface.

Each reputation service (URLhaus, Google Safe Browsing, ...) gets its own
file implementing UrlReputationSource. Their terms differ: some free tiers
forbid commercial use, so the analyzer must never depend on one of them.

Privacy: a reputation lookup sends the URL to a third party. Phishing URLs
often carry a per-victim token ("?id=8842"), so the employee's identity can
leave with it. Sources receive the URL only, nothing else from the email.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal, Protocol

# malicious - the source lists this URL as malicious
# clean     - the source has no record (NOT a guarantee of safety)
# error     - the source could not answer
ReputationStatus = Literal["malicious", "clean", "error"]


@dataclass(frozen=True)
class ReputationAnswer:
    status: ReputationStatus
    detail: str | None = None  # e.g. threat type, or the error


class UrlReputationSource(Protocol):
    name: str

    def check_url(self, url: str) -> ReputationAnswer:
        """Look up one URL. Must not raise."""
        ...
