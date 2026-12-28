"""Fake intelligence sources for offline tests."""

from __future__ import annotations

import json
from pathlib import Path

from datetime import datetime, timezone

from emailcheck.intel.content_model import ContentModelAnswer
from emailcheck.intel.dns import TxtAnswer
from emailcheck.intel.domain_age import DomainAgeAnswer
from emailcheck.intel.file_reputation import FileReputationAnswer
from emailcheck.intel.reputation import ReputationAnswer

DNS_RECORDS_FILE = Path(__file__).parent / "fixtures" / "dns_records.json"


class FakeResolver:
    """Replays TXT answers from a dict. Unknown names fail the test loudly."""

    def __init__(self, answers: dict[str, dict]) -> None:
        self._answers = {k.lower(): v for k, v in answers.items() if not k.startswith("_comment")}
        self.queries: list[str] = []

    @classmethod
    def from_recordings(cls, extra: dict[str, dict] | None = None) -> FakeResolver:
        answers = json.loads(DNS_RECORDS_FILE.read_text(encoding="utf-8"))
        answers.update(extra or {})
        return cls(answers)

    def txt(self, name: str) -> TxtAnswer:
        self.queries.append(name)
        entry = self._answers.get(name.lower())
        if entry is None:
            raise AssertionError(f"unexpected DNS lookup: {name}")
        return TxtAnswer(
            status=entry["status"],
            records=tuple(entry.get("records", ())),
            error=entry.get("error"),
        )


class FakeDomainAge:
    """Registration dates by domain. Unknown domains fail the test."""

    def __init__(self, registered: dict[str, str | None]) -> None:
        # value: ISO date, or None for "not_found"
        self._registered = registered
        self.queries: list[str] = []

    def registration_date(self, domain: str) -> DomainAgeAnswer:
        self.queries.append(domain)
        if domain not in self._registered:
            raise AssertionError(f"unexpected domain age lookup: {domain}")
        value = self._registered[domain]
        if value is None:
            return DomainAgeAnswer(status="not_found")
        return DomainAgeAnswer(
            status="ok", registered=datetime.fromisoformat(value).replace(tzinfo=timezone.utc)
        )


class FakeReputation:
    """Lists the given URLs as malicious; everything else is clean."""

    def __init__(self, malicious: dict[str, str], name: str = "FakeList") -> None:
        self.name = name
        self._malicious = malicious
        self.queries: list[str] = []

    def check_url(self, url: str) -> ReputationAnswer:
        self.queries.append(url)
        if url in self._malicious:
            return ReputationAnswer(status="malicious", detail=self._malicious[url])
        return ReputationAnswer(status="clean")


class FakeFileReputation:
    """Knows the given SHA-256 hashes as malware; everything else is unknown."""

    def __init__(self, malicious: dict[str, str], name: str = "FakeBazaar") -> None:
        self.name = name
        self._malicious = malicious
        self.queries: list[str] = []

    def check_sha256(self, sha256: str) -> FileReputationAnswer:
        self.queries.append(sha256)
        if sha256 in self._malicious:
            return FileReputationAnswer(status="malicious", detail=self._malicious[sha256])
        return FileReputationAnswer(status="unknown")


class FakeContentModel:
    """Returns a fixed answer and records what it was asked."""

    name = "FakeModel"

    def __init__(self, answer: ContentModelAnswer) -> None:
        self._answer = answer
        self.calls: list[tuple[str, str]] = []

    def assess(self, subject: str, body: str) -> ContentModelAnswer:
        self.calls.append((subject, body))
        return self._answer
