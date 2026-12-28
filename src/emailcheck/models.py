"""Plain data structures produced by the parser.

Everything here is a dataclass so the analyzers can be tested with
hand-built objects and the CLI can dump any result to JSON.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Literal

# "report_button": sent by the Outlook add-in, the original email itself.
ForwardType = Literal["attachment", "inline", "none", "report_button"]


@dataclass(frozen=True)
class Address:
    display_name: str
    address: str

    @property
    def domain(self) -> str:
        """Lower-cased part after the last '@', or '' if there is none."""
        _, _, domain = self.address.rpartition("@")
        return domain.lower()


@dataclass(frozen=True)
class Attachment:
    filename: str | None
    content_type: str  # as declared by the sender; never trusted
    size: int  # bytes after transfer decoding
    sha256: str
    disposition: str | None  # "attachment", "inline" or None
    # The decoded bytes, kept in memory for static inspection only: never
    # executed, rendered, decompressed or written to disk. Left out of
    # JSON output, equality and repr.
    content: bytes = field(default=b"", repr=False, compare=False)


@dataclass(frozen=True)
class FoundUrl:
    url: str
    # Where the URL was found: "text", "html_href", "html_src",
    # "html_form" or "html_text" (a bare URL in the visible HTML text).
    source: str
    # For links: the visible text the reader clicks on. A mismatch between
    # this and the real URL is a classic phishing signal (analyzed later).
    display_text: str | None = None


@dataclass
class ParsedEmail:
    headers: list[tuple[str, str]]
    from_address: Address | None
    reply_to: list[Address]
    to: list[Address]
    cc: list[Address]
    subject: str | None
    date: str | None
    message_id: str | None
    text_body: str
    html_body: str
    urls: list[FoundUrl]
    attachments: list[Attachment]
    # True when the original headers could not be recovered (inline
    # forward): authentication and relay checks cannot run on this email.
    headers_unavailable: bool = False
    # MIME/header defects the stdlib parser reported. Malformed structure
    # is itself a weak signal.
    defects: list[str] = field(default_factory=list)

    def header_values(self, name: str) -> list[str]:
        """All values of a header, case-insensitive, in order."""
        lname = name.lower()
        return [value for key, value in self.headers if key.lower() == lname]


@dataclass
class Submission:
    """What an employee sent to the checker: who forwarded what, and how."""

    forwarder: Address | None
    forward_type: ForwardType
    original: ParsedEmail
    # Text the employee wrote above an inline forward ("is this real?").
    forwarder_note: str = ""
    notes: list[str] = field(default_factory=list)


_NOT_SERIALIZED = frozenset({"content"})


def _dict_factory(items: list[tuple[str, Any]]) -> dict[str, Any]:
    return {key: value for key, value in items if key not in _NOT_SERIALIZED}


def to_dict(obj: Any) -> dict[str, Any]:
    """Convert a model to JSON-ready primitives (attachment bytes left out)."""
    return asdict(obj, dict_factory=_dict_factory)
