"""File reputation interface: look up an attachment by its SHA-256.

Only the hash leaves the system, never the file: an attachment may hold
the employee's private data, and uploading it to a public sandbox would
leak it.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal, Protocol

# malicious - the source knows this file as malware
# unknown   - the source has never seen it (NOT a sign of safety: most
#             phishing attachments are new or unique per victim)
# error     - the source could not answer
FileReputationStatus = Literal["malicious", "unknown", "error"]


@dataclass(frozen=True)
class FileReputationAnswer:
    status: FileReputationStatus
    detail: str | None = None  # malware family, or the error


class FileReputationSource(Protocol):
    name: str

    def check_sha256(self, sha256: str) -> FileReputationAnswer:
        """Look up one hash. Must not raise."""
        ...
