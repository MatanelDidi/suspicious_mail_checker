"""DomainAgeSource backed by RDAP (RFC 9082/9083), standard library only.

RDAP is the structured successor to WHOIS, run by the domain registries.
rdap.org redirects each query to the registry responsible for the TLD.
The query goes to the registry, never to the domain itself.

Not every ccTLD offers RDAP; those answer not_found and the analyzer stays
silent about age.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from datetime import datetime, timezone
from urllib.parse import quote

from emailcheck.intel.domain_age import DomainAgeAnswer

DEFAULT_ENDPOINT = "https://rdap.org/domain/"
MAX_RESPONSE_BYTES = 1_000_000


class RdapDomainAge:
    def __init__(self, endpoint: str = DEFAULT_ENDPOINT, timeout: float = 5.0) -> None:
        self._endpoint = endpoint
        self._timeout = timeout

    def registration_date(self, domain: str) -> DomainAgeAnswer:
        request = urllib.request.Request(
            self._endpoint + quote(domain, safe=""),
            headers={"Accept": "application/rdap+json", "User-Agent": "emailcheck/0.1"},
        )
        try:
            with urllib.request.urlopen(request, timeout=self._timeout) as response:
                data = json.loads(response.read(MAX_RESPONSE_BYTES))
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                return DomainAgeAnswer(status="not_found")
            return DomainAgeAnswer(status="error", error=f"HTTP {exc.code}")
        except (urllib.error.URLError, TimeoutError, ValueError, OSError) as exc:
            return DomainAgeAnswer(status="error", error=type(exc).__name__)
        return parse_rdap(data)


def parse_rdap(data: object) -> DomainAgeAnswer:
    if not isinstance(data, dict):
        return DomainAgeAnswer(status="error", error="unexpected RDAP response")
    for event in data.get("events") or []:
        if isinstance(event, dict) and event.get("eventAction") == "registration":
            try:
                registered = datetime.fromisoformat(str(event.get("eventDate")).replace("Z", "+00:00"))
            except ValueError:
                return DomainAgeAnswer(status="error", error="bad registration date")
            if registered.tzinfo is None:
                registered = registered.replace(tzinfo=timezone.utc)
            return DomainAgeAnswer(status="ok", registered=registered.astimezone(timezone.utc))
    return DomainAgeAnswer(status="error", error="no registration date in RDAP response")
