"""Read-only access to the mailbox service's results database.

The database is opened with SQLite's read-only mode, so no bug in the
dashboard can change a result. Every value returned here may come from a
hostile email: templates escape it, and display_text() also removes
direction-control characters and defangs links before it is shown.
"""

from __future__ import annotations

import json
import re
import sqlite3
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

from emailcheck.analyzers.content_rules import safe_excerpt

PROCESSED = ("replied", "failed")
LEVELS = ("malicious", "suspicious", "no_suspicious_signs")
PAGE_SIZE = 50


# Direction controls, invisible characters and C0/C1 controls.
_HIDDEN_CHARS = re.compile("[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff\u00ad]")


def display_text(value: str | None, limit: int = 120) -> str:
    """Hostile text made safe to read: no bidi tricks, links defanged, shortened."""
    return safe_excerpt(value or "", limit=limit)


def display_address(value: str | None, limit: int = 120) -> str:
    """An email address: hidden and direction characters removed, shortened.

    Not defanged: an address is shown as text and is never a link, and
    "dana[.]levi@..." would only make it harder to read.
    """
    text = _HIDDEN_CHARS.sub("", value or "")
    return text if len(text) <= limit else text[: limit - 1] + "…"


@dataclass
class Week:
    start: date
    counts: dict[str, int] = field(default_factory=lambda: dict.fromkeys(LEVELS, 0))
    failed: int = 0
    partial: int = 0

    @property
    def total(self) -> int:
        return sum(self.counts.values()) + self.failed


@dataclass(frozen=True)
class Overview:
    weeks: list[Week]
    total: int
    by_verdict: dict[str, int]
    failed: int
    partial: int
    rejected: int


@dataclass(frozen=True)
class EmailRow:
    id: int
    received_at: datetime
    forwarder: str
    claimed_sender: str | None  # None once purged by retention
    subject: str | None
    verdict: str | None  # None when the analysis failed
    status: str
    partial: bool
    purged: bool


@dataclass(frozen=True)
class SignalView:
    analyzer: str
    name: str
    severity: str
    explanation: str | None  # English, quotes the email; None once purged


@dataclass(frozen=True)
class EmailDetail:
    row: EmailRow
    forward_type: str | None
    rules: list[str]
    caveats: list[str]
    signals: list[SignalView]
    reply_text: str | None


def _week_start(day: date) -> date:
    return day - timedelta(days=day.weekday())  # Monday


class ResultsReader:
    def __init__(self, path: str | Path) -> None:
        path = Path(path)
        if not path.is_file():
            raise FileNotFoundError(f"results database not found: {path}")
        # mode=ro: SQLite refuses every write on this connection.
        uri = f"{path.resolve().as_uri()}?mode=ro"
        self._db = sqlite3.connect(uri, uri=True, check_same_thread=False)

    def close(self) -> None:
        self._db.close()

    def _row(self, values: tuple) -> EmailRow:
        (row_id, received_at, forwarder, claimed_sender, subject, verdict, status,
         partial, purged_at) = values
        return EmailRow(
            id=row_id,
            received_at=datetime.fromisoformat(received_at),
            forwarder=forwarder or "",
            claimed_sender=claimed_sender,
            subject=subject,
            verdict=verdict,
            status=status,
            partial=bool(partial),
            purged=purged_at is not None,
        )

    _COLUMNS = (
        "id, received_at, forwarder, claimed_sender, subject, verdict, status, partial, "
        "content_purged_at"
    )

    def overview(self, now: datetime, weeks: int = 12) -> Overview:
        first = _week_start(now.astimezone(timezone.utc).date()) - timedelta(weeks=weeks - 1)
        by_week = {first + timedelta(weeks=i): Week(first + timedelta(weeks=i)) for i in range(weeks)}
        rows = self._db.execute(
            "SELECT received_at, verdict, status, partial FROM submissions "
            f"WHERE status IN {PROCESSED} AND received_at >= ?",
            (first.isoformat(),),
        )
        for received_at, verdict, status, partial in rows:
            week = by_week.get(_week_start(datetime.fromisoformat(received_at).date()))
            if week is None:
                continue
            if status == "failed" or verdict not in LEVELS:
                week.failed += 1
            else:
                week.counts[verdict] += 1
            week.partial += bool(partial)

        by_verdict = dict.fromkeys(LEVELS, 0)
        for verdict, count in self._db.execute(
            f"SELECT verdict, COUNT(*) FROM submissions WHERE status = 'replied' GROUP BY verdict"
        ):
            if verdict in by_verdict:
                by_verdict[verdict] = count

        def count(where: str) -> int:
            return self._db.execute(f"SELECT COUNT(*) FROM submissions WHERE {where}").fetchone()[0]

        return Overview(
            weeks=list(by_week.values()),
            total=count(f"status IN {PROCESSED}"),
            by_verdict=by_verdict,
            failed=count("status = 'failed'"),
            partial=count(f"status IN {PROCESSED} AND partial = 1"),
            rejected=count("status = 'rejected'"),
        )

    def emails(
        self,
        *,
        verdict: str | None = None,
        date_from: date | None = None,
        date_to: date | None = None,
        page: int = 1,
    ) -> tuple[list[EmailRow], bool]:
        """One page of checked emails, newest first, and whether there is a next page."""
        where = [f"status IN {PROCESSED}"]
        params: list[object] = []
        if verdict == "failed":
            where.append("status = 'failed'")
        elif verdict in LEVELS:
            where.append("verdict = ?")
            params.append(verdict)
        if date_from:
            where.append("received_at >= ?")
            params.append(date_from.isoformat())
        if date_to:
            where.append("received_at < ?")
            params.append((date_to + timedelta(days=1)).isoformat())
        params += [PAGE_SIZE + 1, (max(page, 1) - 1) * PAGE_SIZE]
        rows = self._db.execute(
            f"SELECT {self._COLUMNS} FROM submissions WHERE {' AND '.join(where)} "
            "ORDER BY received_at DESC, id DESC LIMIT ? OFFSET ?",
            params,
        ).fetchall()
        return [self._row(r) for r in rows[:PAGE_SIZE]], len(rows) > PAGE_SIZE

    def email(self, email_id: int) -> EmailDetail | None:
        found = self._db.execute(
            f"SELECT {self._COLUMNS}, forward_type, rules, caveats, signals, details, reply_text "
            f"FROM submissions WHERE id = ? AND status IN {PROCESSED}",
            (email_id,),
        ).fetchone()
        if found is None:
            return None
        row = self._row(found[:9])
        forward_type, rules, caveats, signals, details, reply_text = found[9:]

        signal_views: list[SignalView] = []
        if details:
            # Full analysis still stored: analyzer, name, severity, explanation.
            for result in json.loads(details).get("results", []):
                for s in result.get("signals", []):
                    signal_views.append(SignalView(
                        result.get("analyzer", ""), s.get("name", ""), s.get("severity", ""),
                        s.get("explanation"),
                    ))
        else:
            # After retention only names and severities remain.
            for name, severity in json.loads(signals or "[]"):
                signal_views.append(SignalView("", name, severity, None))

        return EmailDetail(
            row=row,
            forward_type=forward_type,
            rules=json.loads(rules or "[]"),
            caveats=json.loads(caveats or "[]"),
            signals=signal_views,
            reply_text=reply_text,
        )
