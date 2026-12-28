"""Dashboard accounts, sessions and login rate limiting (SQLite, own file).

- Passwords: hashlib.scrypt (standard library, designed for passwords and
  accepted by OWASP), a random 16-byte salt per password, compared in
  constant time. Only the hash is stored.
- Sessions live on the server. The cookie carries a random token; the
  database keeps only its SHA-256, so a leaked database cannot be used to
  log in. Logout deletes the row, so a stolen cookie stops working.
- Failed logins are counted per username and per client address. Unknown
  users and wrong passwords take the same path and the same time, so the
  login form does not reveal which usernames exist.

This is the only data the dashboard writes; the results database is opened
read-only.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id            INTEGER PRIMARY KEY,
    username      TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    created_at    TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    user_id    INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    csrf_token TEXT NOT NULL,
    expires_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS login_failures (
    id       INTEGER PRIMARY KEY,
    at       TEXT NOT NULL,
    username TEXT NOT NULL,
    client   TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS login_failures_at ON login_failures (at);
"""

SESSION_HOURS = 8
FAILURE_WINDOW = timedelta(minutes=15)
MAX_FAILURES_PER_USER = 5
MAX_FAILURES_PER_CLIENT = 20
MIN_PASSWORD_LENGTH = 12


@dataclass(frozen=True)
class ScryptParams:
    # OWASP's suggestion: N=2^17, r=8, p=1 (128 MiB, a few hundred ms).
    n: int = 2**17
    r: int = 8
    p: int = 1

    @property
    def maxmem(self) -> int:
        return 128 * self.r * self.n * 2  # twice what scrypt needs


DEFAULT_PARAMS = ScryptParams()


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def hash_password(password: str, params: ScryptParams = DEFAULT_PARAMS) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(
        password.encode("utf-8"), salt=salt, n=params.n, r=params.r, p=params.p,
        maxmem=params.maxmem, dklen=32,
    )
    return f"scrypt${params.n}${params.r}${params.p}${_b64(salt)}${_b64(digest)}"


def verify_password(password: str, stored: str) -> bool:
    try:
        scheme, n, r, p, salt, digest = stored.split("$")
        if scheme != "scrypt":
            return False
        params = ScryptParams(int(n), int(r), int(p))
        expected = base64.b64decode(digest)
        actual = hashlib.scrypt(
            password.encode("utf-8"), salt=base64.b64decode(salt), n=params.n, r=params.r,
            p=params.p, maxmem=params.maxmem, dklen=len(expected),
        )
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(actual, expected)


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("ascii", "replace")).hexdigest()


def _iso(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).isoformat(timespec="seconds")


class RateLimited(Exception):
    """Too many failed logins; try again later."""


@dataclass(frozen=True)
class Session:
    user_id: int
    username: str
    csrf_token: str


class AuthStore:
    def __init__(self, path: str | Path, params: ScryptParams = DEFAULT_PARAMS) -> None:
        if str(path) != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        # The web server may serve requests from several threads.
        self._db = sqlite3.connect(str(path), check_same_thread=False)
        self._db.execute("PRAGMA foreign_keys = ON")
        self._db.executescript(SCHEMA)
        self._db.commit()
        self._params = params
        # Verified when the username does not exist, so both cases cost the same.
        self._dummy_hash = hash_password(secrets.token_urlsafe(16), params)

    def close(self) -> None:
        self._db.close()

    # --- accounts -------------------------------------------------------------

    def set_user(self, username: str, password: str, now: datetime) -> None:
        """Create the account, or replace its password (and end its sessions)."""
        username = username.strip()
        if not username or len(username) > 64:
            raise ValueError("username must be 1 to 64 characters")
        if len(password) < MIN_PASSWORD_LENGTH:
            raise ValueError(f"password must be at least {MIN_PASSWORD_LENGTH} characters")
        password_hash = hash_password(password, self._params)
        self._db.execute(
            "INSERT INTO users (username, password_hash, created_at) VALUES (?, ?, ?) "
            "ON CONFLICT (username) DO UPDATE SET password_hash = excluded.password_hash",
            (username, password_hash, _iso(now)),
        )
        self._db.execute(
            "DELETE FROM sessions WHERE user_id = (SELECT id FROM users WHERE username = ?)",
            (username,),
        )
        self._db.commit()

    def has_users(self) -> bool:
        return self._db.execute("SELECT 1 FROM users LIMIT 1").fetchone() is not None

    # --- login ----------------------------------------------------------------

    def _failures_since(self, column: str, value: str, since: datetime) -> int:
        return self._db.execute(
            f"SELECT COUNT(*) FROM login_failures WHERE {column} = ? AND at >= ?",
            (value, _iso(since)),
        ).fetchone()[0]

    def login(self, username: str, password: str, client: str, now: datetime) -> str | None:
        """A new session token, or None for wrong credentials.

        Raises RateLimited before checking the password when there were too
        many recent failures for this username or this client.
        """
        username = username.strip()[:64]
        since = now - FAILURE_WINDOW
        if (
            self._failures_since("username", username, since) >= MAX_FAILURES_PER_USER
            or self._failures_since("client", client, since) >= MAX_FAILURES_PER_CLIENT
        ):
            raise RateLimited

        row = self._db.execute(
            "SELECT id, password_hash FROM users WHERE username = ?", (username,)
        ).fetchone()
        ok = verify_password(password, row[1] if row else self._dummy_hash) and row is not None
        if not ok:
            self._db.execute(
                "INSERT INTO login_failures (at, username, client) VALUES (?, ?, ?)",
                (_iso(now), username, client),
            )
            self._db.commit()
            return None

        token = secrets.token_urlsafe(32)
        self._db.execute("DELETE FROM sessions WHERE expires_at < ?", (_iso(now),))
        self._db.execute(
            "DELETE FROM login_failures WHERE at < ?", (_iso(now - FAILURE_WINDOW),)
        )
        self._db.execute(
            "INSERT INTO sessions (token_hash, user_id, csrf_token, expires_at) VALUES (?, ?, ?, ?)",
            (_token_hash(token), row[0], secrets.token_urlsafe(32),
             _iso(now + timedelta(hours=SESSION_HOURS))),
        )
        self._db.commit()
        return token

    def session(self, token: str, now: datetime) -> Session | None:
        if not token:
            return None
        row = self._db.execute(
            "SELECT s.user_id, u.username, s.csrf_token FROM sessions s "
            "JOIN users u ON u.id = s.user_id WHERE s.token_hash = ? AND s.expires_at > ?",
            (_token_hash(token), _iso(now)),
        ).fetchone()
        return Session(*row) if row else None

    def logout(self, token: str) -> None:
        self._db.execute("DELETE FROM sessions WHERE token_hash = ?", (_token_hash(token),))
        self._db.commit()
