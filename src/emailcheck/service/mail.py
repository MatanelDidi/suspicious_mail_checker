"""Mailbox (IMAP) and outgoing mail (SMTP), each behind an interface.

Both use the standard library and verified TLS (the system's certificate
store, hostname checked). Tests use fakes; nothing here runs without a
server.
"""

from __future__ import annotations

import imaplib
import re
import smtplib
import ssl
from collections.abc import Callable
from dataclasses import dataclass
from email.message import EmailMessage
from typing import Protocol

from emailcheck.parser import MAX_EMAIL_BYTES

MAX_MESSAGES_PER_POLL = 50


@dataclass(frozen=True)
class IncomingMessage:
    uid: str
    raw: bytes | None  # None when the message is too large to fetch
    size: int


class Mailbox(Protocol):
    def fetch_new(self) -> list[IncomingMessage]: ...

    def done(self, uid: str) -> None:
        """The message was handled: never fetch it again."""
        ...

    def close(self) -> None: ...


class MailSender(Protocol):
    def send(self, message: EmailMessage) -> None: ...


# --- IMAP ---------------------------------------------------------------------

_SIZE_RE = re.compile(rb"RFC822\.SIZE (\d+)")


class ImapMailbox:
    def __init__(
        self,
        host: str,
        port: int,
        user: str,
        password: str,
        folder: str = "INBOX",
        delete_when_done: bool = True,
        connect: Callable[..., imaplib.IMAP4] | None = None,
    ) -> None:
        connect = connect or imaplib.IMAP4_SSL
        self._imap = connect(host, port, ssl_context=ssl.create_default_context(), timeout=60)
        self._imap.login(user, password)
        status, _ = self._imap.select(folder)
        if status != "OK":
            raise RuntimeError(f"cannot open IMAP folder {folder!r}")
        self._delete = delete_when_done

    def _check(self, status: str, what: str) -> None:
        if status != "OK":
            raise RuntimeError(f"IMAP {what} failed")

    def fetch_new(self) -> list[IncomingMessage]:
        status, data = self._imap.uid("SEARCH", None, "UNSEEN")
        self._check(status, "SEARCH")
        uids = (data[0] or b"").split()[:MAX_MESSAGES_PER_POLL]
        messages: list[IncomingMessage] = []
        for uid in uids:
            uid_text = uid.decode("ascii")
            # Size first, so a huge message is never downloaded.
            status, data = self._imap.uid("FETCH", uid_text, "(RFC822.SIZE)")
            self._check(status, "FETCH size")
            match = _SIZE_RE.search(b" ".join(p if isinstance(p, bytes) else p[0] for p in data if p))
            size = int(match.group(1)) if match else 0
            if size > MAX_EMAIL_BYTES:
                messages.append(IncomingMessage(uid_text, None, size))
                continue
            # BODY.PEEK leaves the message unread until we are done with it.
            status, data = self._imap.uid("FETCH", uid_text, "(BODY.PEEK[])")
            self._check(status, "FETCH body")
            raw = next((part[1] for part in data if isinstance(part, tuple)), None)
            messages.append(IncomingMessage(uid_text, raw, size or len(raw or b"")))
        return messages

    def done(self, uid: str) -> None:
        flags = r"(\Seen \Deleted)" if self._delete else r"(\Seen)"
        status, _ = self._imap.uid("STORE", uid, "+FLAGS", flags)
        self._check(status, "STORE")
        if self._delete:
            self._imap.expunge()

    def close(self) -> None:
        try:
            self._imap.close()
        finally:
            self._imap.logout()


# --- SMTP ---------------------------------------------------------------------


class SmtpSender:
    def __init__(
        self,
        host: str,
        port: int,
        user: str,
        password: str,
        security: str = "starttls",
        smtp_factory: Callable[..., smtplib.SMTP] | None = None,
        smtp_ssl_factory: Callable[..., smtplib.SMTP_SSL] | None = None,
    ) -> None:
        self._host, self._port = host, port
        self._user, self._password = user, password
        self._security = security
        self._smtp = smtp_factory or smtplib.SMTP
        self._smtp_ssl = smtp_ssl_factory or smtplib.SMTP_SSL

    def send(self, message: EmailMessage) -> None:
        context = ssl.create_default_context()
        if self._security == "ssl":
            client = self._smtp_ssl(self._host, self._port, context=context, timeout=60)
        else:
            client = self._smtp(self._host, self._port, timeout=60)
        with client:
            if self._security != "ssl":
                client.starttls(context=context)  # never send credentials in the clear
            client.login(self._user, self._password)
            client.send_message(message)
