"""What analyzers return: named signals, never verdicts.

The rule engine (a later phase) turns signals into a verdict. Analyzers only
report what they observed, how much it matters, and why, in one line.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal

Severity = Literal["info", "low", "medium", "high"]
SEVERITY_ORDER: dict[str, int] = {"info": 0, "low": 1, "medium": 2, "high": 3}

AnalysisStatus = Literal["analyzed", "not_analyzed"]


@dataclass(frozen=True)
class Signal:
    name: str  # stable snake_case id, used by the rule engine
    severity: Severity
    explanation: str  # one line, for humans


@dataclass
class AnalyzerResult:
    analyzer: str
    status: AnalysisStatus
    signals: list[Signal] = field(default_factory=list)
    # Why the analyzer did not run, when status is "not_analyzed".
    reason: str | None = None

    @classmethod
    def not_analyzed(cls, analyzer: str, reason: str) -> AnalyzerResult:
        return cls(analyzer=analyzer, status="not_analyzed", reason=reason)

    def names(self) -> set[str]:
        return {s.name for s in self.signals}

    def get(self, name: str) -> Signal | None:
        return next((s for s in self.signals if s.name == name), None)
