"""Service settings, read from the environment (and an optional .env file)."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from emailcheck.pipeline import ConfigError


def load_env_file(path: str | Path = ".env") -> None:
    """Load KEY=VALUE lines into os.environ without overriding what is set.

    Enough for this project's .env (no interpolation, no multi-line values),
    so it needs no third-party package. A missing file is not an error:
    Docker Compose passes the same values as real environment variables.
    """
    path = Path(path)
    if not path.is_file():
        return
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip().removeprefix("export ").strip()
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
            value = value[1:-1]
        os.environ.setdefault(key, value)


def _required(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value:
        raise ConfigError(f"{name} is not set")
    return value


def _int(name: str, default: int) -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError:
        raise ConfigError(f"{name} must be a whole number, not {raw!r}") from None
    if value < 0:
        raise ConfigError(f"{name} must not be negative")
    return value


def _bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name, "").strip().lower()
    if not raw:
        return default
    if raw in {"1", "true", "yes", "on"}:
        return True
    if raw in {"0", "false", "no", "off"}:
        return False
    raise ConfigError(f"{name} must be true or false, not {raw!r}")


def _list(name: str) -> frozenset[str]:
    return frozenset(
        item.strip().lower() for item in os.environ.get(name, "").split(",") if item.strip()
    )


@dataclass(frozen=True)
class ServiceConfig:
    imap_host: str
    imap_port: int
    imap_user: str
    imap_password: str
    imap_folder: str
    smtp_host: str
    smtp_port: int
    smtp_user: str
    smtp_password: str
    # "starttls" (port 587) or "ssl" (port 465)
    smtp_security: str
    # The address replies come from; also never accepted as a submitter.
    reply_from: str
    # Addresses ("alice@corp.example") and whole domains ("@corp.example").
    allowed_senders: frozenset[str]
    # Accept a submission only if our own mail server authenticated the
    # forwarder's domain (DMARC pass, or aligned DKIM pass). See gate.py.
    require_sender_auth: bool
    trusted_authserv_ids: frozenset[str]
    rate_limit_per_sender_per_hour: int
    rate_limit_total_per_hour: int
    database_path: str
    raw_retention_days: int
    poll_seconds: int
    # Delete processed messages from the mailbox, so the only raw copy is
    # ours and the 30-day retention applies to it.
    delete_from_mailbox: bool
    # Shown at the end of every reply, e.g. "security@corp.example, ext. 1234".
    security_contact: str = ""
    # Reports from the Outlook button (phase 9). Empty: the button is not used.
    report_queue_path: str = ""

    @classmethod
    def from_env(cls) -> ServiceConfig:
        smtp_port = _int("SMTP_PORT", 587)
        security = os.environ.get("SMTP_SECURITY", "").strip().lower() or (
            "ssl" if smtp_port == 465 else "starttls"
        )
        if security not in {"starttls", "ssl"}:
            raise ConfigError("SMTP_SECURITY must be starttls or ssl")
        imap_user = _required("IMAP_USER")
        config = cls(
            imap_host=_required("IMAP_HOST"),
            imap_port=_int("IMAP_PORT", 993),
            imap_user=imap_user,
            imap_password=_required("IMAP_PASSWORD"),
            imap_folder=os.environ.get("IMAP_FOLDER", "").strip() or "INBOX",
            smtp_host=_required("SMTP_HOST"),
            smtp_port=smtp_port,
            smtp_user=os.environ.get("SMTP_USER", "").strip() or imap_user,
            smtp_password=os.environ.get("SMTP_PASSWORD", "") or os.environ.get("IMAP_PASSWORD", ""),
            smtp_security=security,
            reply_from=(os.environ.get("REPLY_FROM", "").strip() or imap_user).lower(),
            allowed_senders=_list("ALLOWED_SENDERS"),
            require_sender_auth=_bool("REQUIRE_SENDER_AUTH", True),
            trusted_authserv_ids=_list("TRUSTED_AUTHSERV_IDS"),
            rate_limit_per_sender_per_hour=_int("RATE_LIMIT_PER_SENDER_PER_HOUR", 20),
            rate_limit_total_per_hour=_int("RATE_LIMIT_TOTAL_PER_HOUR", 200),
            database_path=os.environ.get("DATABASE_PATH", "").strip() or "data/results.sqlite3",
            raw_retention_days=_int("RAW_EMAIL_RETENTION_DAYS", 30),
            poll_seconds=_int("POLL_SECONDS", 60),
            delete_from_mailbox=_bool("DELETE_FROM_MAILBOX", True),
            security_contact=os.environ.get("SECURITY_CONTACT", "").strip(),
            report_queue_path=os.environ.get("REPORT_QUEUE_PATH", "").strip(),
        )
        config.validate()
        return config

    def validate(self) -> None:
        if not self.allowed_senders:
            raise ConfigError("ALLOWED_SENDERS is empty: nobody could submit an email")
        if self.require_sender_auth and not self.trusted_authserv_ids:
            # Without knowing which Authentication-Results header our server
            # adds, a forged header in the submission would be believed.
            raise ConfigError(
                "REQUIRE_SENDER_AUTH needs TRUSTED_AUTHSERV_IDS (the authserv-id your "
                "mail server writes in Authentication-Results)"
            )
        if self.poll_seconds < 5:
            raise ConfigError("POLL_SECONDS must be at least 5")
