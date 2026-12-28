"""Settings for the report API (the Outlook button's server side).

The API gets only what it needs: no mail passwords, no results database.
"""

from __future__ import annotations

import os
import uuid
from dataclasses import dataclass
from urllib.parse import urlsplit

from emailcheck.pipeline import ConfigError
from emailcheck.report.token import GUID, SCOPE_NAME
from emailcheck.service.config import _int, _list, _required


def _public_url(name: str) -> str:
    """https://host[:port], no path: the origin the add-in files are served from."""
    value = _required(name).rstrip("/")
    parts = urlsplit(value)
    if parts.scheme != "https" or not parts.hostname or parts.path or parts.query or parts.fragment:
        raise ConfigError(f"{name} must look like https://report.example.com (https, no path)")
    if parts.username or parts.password:
        raise ConfigError(f"{name} must not contain a user name or password")
    return value


def _guid(name: str) -> str:
    value = _required(name).lower()
    if not GUID.match(value):
        raise ConfigError(f"{name} must be a GUID such as 11111111-2222-3333-4444-555555555555")
    return value


@dataclass(frozen=True)
class ReportSettings:
    # Where Outlook loads the add-in from, and where it sends reports.
    public_url: str
    tenant_id: str
    client_id: str
    scope: str
    queue_path: str
    allowed_senders: frozenset[str]
    rate_limit_per_sender_per_hour: int
    rate_limit_total_per_hour: int
    # The checker's own address: shown as the fallback ("forward it to ...")
    # and never accepted as a reporter.
    reply_from: str = ""
    provider_name: str = "Security team"
    more_info_url: str = ""

    @classmethod
    def from_env(cls) -> ReportSettings:
        scope = os.environ.get("REPORT_API_SCOPE", "").strip() or "Report.Submit"
        if not SCOPE_NAME.match(scope):
            raise ConfigError("REPORT_API_SCOPE must be a plain scope name such as Report.Submit")
        more_info = os.environ.get("REPORT_MORE_INFO_URL", "").strip()
        if more_info and urlsplit(more_info).scheme != "https":
            raise ConfigError("REPORT_MORE_INFO_URL must be an https URL")
        settings = cls(
            public_url=_public_url("REPORT_PUBLIC_URL"),
            tenant_id=_guid("ENTRA_TENANT_ID"),
            client_id=_guid("ENTRA_CLIENT_ID"),
            scope=scope,
            queue_path=os.environ.get("REPORT_QUEUE_PATH", "").strip() or "data/reports.sqlite3",
            allowed_senders=_list("ALLOWED_SENDERS"),
            rate_limit_per_sender_per_hour=_int("RATE_LIMIT_PER_SENDER_PER_HOUR", 20),
            rate_limit_total_per_hour=_int("RATE_LIMIT_TOTAL_PER_HOUR", 200),
            reply_from=(os.environ.get("REPLY_FROM", "").strip() or os.environ.get("IMAP_USER", "").strip()).lower(),
            provider_name=os.environ.get("REPORT_PROVIDER_NAME", "").strip() or "Security team",
            more_info_url=more_info,
        )
        if not settings.allowed_senders:
            raise ConfigError("ALLOWED_SENDERS is empty: nobody could report an email")
        return settings

    @property
    def addin_id(self) -> str:
        """The manifest's add-in ID: stable for one deployment, unique across them."""
        return str(uuid.uuid5(uuid.NAMESPACE_URL, f"{self.public_url}#{self.client_id}"))

    @property
    def full_scope(self) -> str:
        return f"api://{self.client_id}/{self.scope}"
