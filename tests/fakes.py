"""Fake intelligence sources for offline tests."""

from __future__ import annotations

import json
from pathlib import Path

from emailcheck.intel.dns import TxtAnswer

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
