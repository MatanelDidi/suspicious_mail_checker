"""Reports waiting for the service, in a small SQLite file of their own.

The API only puts reports in; the mail service takes them out, analyzes
them, replies and deletes them. Keeping this hand-off in its own file means
the API container never needs the results database or any mail password.

A report holds the raw suspicious email, so it is deleted as soon as it is
processed. From then on the results database and its 30-day retention
apply, exactly as for a forwarded email.

The "intake" table remembers when each reporter's reports arrived (no
content), so the API can refuse a flood before it reaches the queue.
"""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path

_SCHEMA = """
CREATE TABLE IF NOT EXISTS reports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    received_at TEXT NOT NULL,
    reporter TEXT NOT NULL,
    raw BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS intake (
    reporter TEXT NOT NULL,
    at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS intake_at ON intake (at);
"""

INTAKE_KEEP = timedelta(days=1)


def _iso(moment: datetime) -> str:
    return moment.isoformat(timespec="seconds")


@dataclass(frozen=True)
class QueuedReport:
    id: int
    received_at: str
    reporter: str
    raw: bytes


class ReportQueue:
    def __init__(self, path: str | Path) -> None:
        self._db = sqlite3.connect(str(path), timeout=10, isolation_level=None, check_same_thread=False)
        self._db.execute("PRAGMA busy_timeout = 10000")
        self._db.executescript(_SCHEMA)

    def close(self) -> None:
        self._db.close()

    # --- API side ------------------------------------------------------

    def count_since(self, since: datetime, reporter: str | None = None) -> int:
        if reporter is None:
            row = self._db.execute("SELECT COUNT(*) FROM intake WHERE at >= ?", (_iso(since),)).fetchone()
        else:
            row = self._db.execute(
                "SELECT COUNT(*) FROM intake WHERE at >= ? AND reporter = ?", (_iso(since), reporter)
            ).fetchone()
        return int(row[0])

    def add(self, reporter: str, raw: bytes, now: datetime) -> int:
        with self._db:
            self._db.execute("BEGIN IMMEDIATE")
            self._db.execute("DELETE FROM intake WHERE at < ?", (_iso(now - INTAKE_KEEP),))
            self._db.execute("INSERT INTO intake (reporter, at) VALUES (?, ?)", (reporter, _iso(now)))
            cursor = self._db.execute(
                "INSERT INTO reports (received_at, reporter, raw) VALUES (?, ?, ?)",
                (_iso(now), reporter, raw),
            )
        return int(cursor.lastrowid)

    # --- service side --------------------------------------------------

    def pending(self, limit: int = 50) -> list[QueuedReport]:
        rows = self._db.execute(
            "SELECT id, received_at, reporter, raw FROM reports ORDER BY id LIMIT ?", (limit,)
        ).fetchall()
        return [QueuedReport(int(r[0]), r[1], r[2], bytes(r[3])) for r in rows]

    def remove(self, report_id: int) -> None:
        self._db.execute("DELETE FROM reports WHERE id = ?", (report_id,))
