"""Results storage (SQLite, standard library).

Two kinds of data, kept for different times:
- Measurement data, kept: when, who submitted, the verdict, the rule ids and
  the signal names and severities. Enough to measure the system (how many
  emails, which rules fire, how verdicts split) without email content.
- Content, deleted after RAW_EMAIL_RETENTION_DAYS: the raw submission and the
  full analysis, whose explanations quote the email.

The dashboard reads this database (read-only); the columns it needs are
split the same way: subject, claimed sender and the reply text are content
and are purged; the partial flag and caveat ids are kept.

Rejected submissions (unknown sender, rate limit, ...) are recorded without
any content: we do not keep mail from people who were not allowed to send it.
"""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS submissions (
    id              INTEGER PRIMARY KEY,
    received_at     TEXT NOT NULL,      -- ISO 8601, UTC
    status          TEXT NOT NULL,      -- replied | rejected | failed
    reason          TEXT NOT NULL,      -- gate reason, or the failure kind
    forwarder       TEXT,
    message_id      TEXT,
    forward_type    TEXT,
    verdict         TEXT,
    rules           TEXT,               -- JSON: rule ids that fired
    signals         TEXT,               -- JSON: [[name, severity], ...]
    details         TEXT,               -- JSON: full analysis (quotes the email)
    raw             BLOB,               -- the submission as received
    content_purged_at TEXT,
    subject         TEXT,               -- the checked email's subject (content)
    claimed_sender  TEXT,               -- its From address (content)
    reply_text      TEXT,               -- the reply sent (quotes the subject)
    partial         INTEGER,            -- 1 if part of the analysis was not possible
    caveats         TEXT                -- JSON: caveat ids
);
CREATE INDEX IF NOT EXISTS submissions_forwarder_time ON submissions (forwarder, received_at);
CREATE INDEX IF NOT EXISTS submissions_message_id ON submissions (message_id);
CREATE INDEX IF NOT EXISTS submissions_time ON submissions (received_at);
"""

# Columns added after the first release, for databases created before them.
_ADDED_COLUMNS = {
    "subject": "TEXT",
    "claimed_sender": "TEXT",
    "reply_text": "TEXT",
    "partial": "INTEGER",
    "caveats": "TEXT",
}

# Caveat ids that do not mean the analysis was partial.
_NOT_PARTIAL = {"not_proof_of_safety"}


def is_partial(caveat_ids: list[str]) -> bool:
    return any(c not in _NOT_PARTIAL for c in caveat_ids)

# Statuses that count against the rate limit and the duplicate check.
_ACCEPTED = ("replied", "failed")


def _iso(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).isoformat(timespec="seconds")


@dataclass(frozen=True)
class Stats:
    total: int
    by_status: dict[str, int]
    by_verdict: dict[str, int]
    by_rule: dict[str, int]


class Store:
    def __init__(self, path: str | Path) -> None:
        if str(path) != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        self._db = sqlite3.connect(str(path))
        self._migrate()

    def _migrate(self) -> None:
        existing = {r[1] for r in self._db.execute("PRAGMA table_info(submissions)")}
        if existing:
            for column, kind in _ADDED_COLUMNS.items():
                if column not in existing:
                    self._db.execute(f"ALTER TABLE submissions ADD COLUMN {column} {kind}")
        self._db.executescript(SCHEMA)
        self._backfill()
        self._db.commit()

    def _backfill(self) -> None:
        """Fill the new columns from the stored analysis, where it still exists."""
        rows = self._db.execute(
            "SELECT id, details FROM submissions WHERE partial IS NULL AND details IS NOT NULL"
        ).fetchall()
        for row_id, details in rows:
            try:
                data = json.loads(details)
                caveats = [
                    c["id"] for c in data["verdict"]["caveats"] if isinstance(c, dict) and "id" in c
                ]
                original = data.get("original") or {}
                sender = (original.get("from") or {}).get("address")
            except (ValueError, KeyError, TypeError):
                continue
            self._db.execute(
                "UPDATE submissions SET subject = ?, claimed_sender = ?, partial = ?, caveats = ? "
                "WHERE id = ?",
                (original.get("subject"), sender, int(is_partial(caveats)), json.dumps(caveats), row_id),
            )

    def close(self) -> None:
        self._db.close()

    # --- history, for the gate ----------------------------------------------

    def seen_message_id(self, message_id: str) -> bool:
        row = self._db.execute(
            f"SELECT 1 FROM submissions WHERE message_id = ? AND status IN {_ACCEPTED} LIMIT 1",
            (message_id,),
        ).fetchone()
        return row is not None

    def count_accepted_since(self, since: datetime, forwarder: str | None = None) -> int:
        query = f"SELECT COUNT(*) FROM submissions WHERE status IN {_ACCEPTED} AND received_at >= ?"
        params: list[object] = [_iso(since)]
        if forwarder is not None:
            query += " AND forwarder = ?"
            params.append(forwarder)
        return self._db.execute(query, params).fetchone()[0]

    # --- recording ------------------------------------------------------------

    def record_rejected(
        self, now: datetime, reason: str, forwarder: str | None, message_id: str | None
    ) -> int:
        cursor = self._db.execute(
            "INSERT INTO submissions (received_at, status, reason, forwarder, message_id) "
            "VALUES (?, 'rejected', ?, ?, ?)",
            (_iso(now), reason, forwarder, message_id),
        )
        self._db.commit()
        return cursor.lastrowid

    def record_processed(
        self,
        now: datetime,
        *,
        status: str,
        reason: str,
        forwarder: str,
        message_id: str | None,
        raw: bytes,
        forward_type: str | None = None,
        verdict: str | None = None,
        rules: list[str] | None = None,
        signals: list[tuple[str, str]] | None = None,
        details: object = None,
        subject: str | None = None,
        claimed_sender: str | None = None,
        reply_text: str | None = None,
        caveats: list[str] | None = None,
    ) -> int:
        if status not in _ACCEPTED:
            raise ValueError(f"unknown status {status!r}")
        cursor = self._db.execute(
            "INSERT INTO submissions (received_at, status, reason, forwarder, message_id, "
            "forward_type, verdict, rules, signals, details, raw, "
            "subject, claimed_sender, reply_text, partial, caveats) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                _iso(now),
                status,
                reason,
                forwarder,
                message_id,
                forward_type,
                verdict,
                json.dumps(rules or []),
                json.dumps([list(s) for s in signals or []]),
                json.dumps(details, ensure_ascii=False) if details is not None else None,
                raw,
                subject,
                claimed_sender,
                reply_text,
                # A failed analysis is partial by definition.
                int(status == "failed" or is_partial(caveats or [])),
                json.dumps(caveats or []),
            ),
        )
        self._db.commit()
        return cursor.lastrowid

    # --- retention -------------------------------------------------------------

    def purge_content(self, now: datetime, retention_days: int) -> int:
        """Delete raw emails and quoted details older than the retention period."""
        cutoff = _iso(now - timedelta(days=retention_days))
        cursor = self._db.execute(
            "UPDATE submissions SET raw = NULL, details = NULL, subject = NULL, "
            "claimed_sender = NULL, reply_text = NULL, content_purged_at = ? "
            "WHERE received_at < ? AND content_purged_at IS NULL "
            "AND (raw IS NOT NULL OR details IS NOT NULL OR subject IS NOT NULL "
            "OR claimed_sender IS NOT NULL OR reply_text IS NOT NULL)",
            (_iso(now), cutoff),
        )
        self._db.commit()
        return cursor.rowcount

    # --- reading -------------------------------------------------------------------

    def row(self, submission_id: int) -> dict | None:
        cursor = self._db.execute("SELECT * FROM submissions WHERE id = ?", (submission_id,))
        found = cursor.fetchone()
        if found is None:
            return None
        return dict(zip([c[0] for c in cursor.description], found))

    def stats(self) -> Stats:
        def counts(column: str) -> dict[str, int]:
            rows = self._db.execute(
                f"SELECT {column}, COUNT(*) FROM submissions WHERE {column} IS NOT NULL "
                f"GROUP BY {column} ORDER BY COUNT(*) DESC"
            )
            return dict(rows.fetchall())

        by_rule: dict[str, int] = {}
        for (rules,) in self._db.execute("SELECT rules FROM submissions WHERE rules IS NOT NULL"):
            for rule in json.loads(rules):
                by_rule[rule] = by_rule.get(rule, 0) + 1
        total = self._db.execute("SELECT COUNT(*) FROM submissions").fetchone()[0]
        return Stats(
            total=total,
            by_status=counts("status"),
            by_verdict=counts("verdict"),
            by_rule=dict(sorted(by_rule.items(), key=lambda kv: -kv[1])),
        )
