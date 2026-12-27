"""Suspicious email checker: analyze forwarded emails and explain the verdict."""

from emailcheck.models import Address, Attachment, FoundUrl, ParsedEmail, Submission
from emailcheck.forward import parse_submission
from emailcheck.parser import parse_email

__all__ = [
    "Address",
    "Attachment",
    "FoundUrl",
    "ParsedEmail",
    "Submission",
    "parse_email",
    "parse_submission",
]

__version__ = "0.1.0"
