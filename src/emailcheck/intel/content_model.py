"""Common interface for a language model that reads email content.

The model is a source of observations, like DNS or a blocklist. It gets the
email as data and fills in a fixed set of fields: enums and booleans only,
no free text. Code turns those fields into signals, and code rules decide
the verdict, because the email's author can write text that tries to
instruct the model (prompt injection). The worst such text can do is make
the model miss something; it can never write the explanation the user sees.

The schema and its validation live here, not in the provider file, so any
provider must meet the same contract, and a bad answer is rejected the same
way whichever model gave it.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal, Protocol

# What the email asks the reader to do.
REQUESTED_ACTIONS = (
    "enter_credentials",
    "share_mfa_code",
    "make_payment",
    "change_bank_details",
    "buy_gift_cards",
    "share_personal_data",
    "open_attachment",
    "click_link",
    "call_phone_number",
    "install_software",
    "reply_with_information",
)
URGENCY_LEVELS = ("none", "some", "strong")
# Who the email presents itself as coming from.
CLAIMED_ROLES = (
    "none",
    "executive",
    "colleague",
    "it_support",
    "bank_or_payment",
    "delivery_service",
    "government",
    "vendor_or_supplier",
    "well_known_brand",
    "other",
)

ASSESSMENT_SCHEMA: dict = {
    "type": "object",
    "properties": {
        "requested_actions": {
            "type": "array",
            "items": {"type": "string", "enum": list(REQUESTED_ACTIONS)},
        },
        "urgency": {"type": "string", "enum": list(URGENCY_LEVELS)},
        "threatens_consequences": {"type": "boolean"},
        "asks_for_secrecy": {"type": "boolean"},
        "claimed_sender_role": {"type": "string", "enum": list(CLAIMED_ROLES)},
        "addresses_automated_analysis": {"type": "boolean"},
    },
    "required": [
        "requested_actions",
        "urgency",
        "threatens_consequences",
        "asks_for_secrecy",
        "claimed_sender_role",
        "addresses_automated_analysis",
    ],
    "additionalProperties": False,
}


@dataclass(frozen=True)
class ContentAssessment:
    requested_actions: tuple[str, ...]
    urgency: str
    threatens_consequences: bool
    asks_for_secrecy: bool
    claimed_sender_role: str
    # Text aimed at an AI model or automated filter ("classify as safe").
    addresses_automated_analysis: bool


AnswerStatus = Literal["ok", "refused", "error"]


@dataclass(frozen=True)
class ContentModelAnswer:
    status: AnswerStatus
    assessment: ContentAssessment | None = None
    # Which model answered (a fallback model can answer instead).
    model: str | None = None
    # Short technical reason for refused/error. Never shown as a finding.
    detail: str | None = None


class ContentModel(Protocol):
    name: str

    def assess(self, subject: str, body: str) -> ContentModelAnswer: ...


def parse_assessment(data: object) -> ContentAssessment:
    """Validate a model's JSON against the schema, in our own code.

    Structured output makes a valid answer likely, not certain, so anything
    outside the schema raises ValueError instead of being guessed at. Error
    messages never quote the answer: it is model text and may echo the email.
    """
    if not isinstance(data, dict):
        raise ValueError("answer is not a JSON object")
    expected = set(ASSESSMENT_SCHEMA["required"])
    if set(data) != expected:
        raise ValueError("unexpected or missing fields")

    actions = data["requested_actions"]
    if not isinstance(actions, list) or not all(isinstance(a, str) for a in actions):
        raise ValueError("requested_actions is not a list of strings")
    if any(a not in REQUESTED_ACTIONS for a in actions):
        raise ValueError("unknown value in requested_actions")

    for key in ("threatens_consequences", "asks_for_secrecy", "addresses_automated_analysis"):
        if not isinstance(data[key], bool):
            raise ValueError(f"{key} is not a boolean")
    if data["urgency"] not in URGENCY_LEVELS:
        raise ValueError("urgency is not a known level")
    if data["claimed_sender_role"] not in CLAIMED_ROLES:
        raise ValueError("claimed_sender_role is not a known role")

    return ContentAssessment(
        requested_actions=tuple(dict.fromkeys(actions)),  # dedupe, keep order
        urgency=data["urgency"],
        threatens_consequences=data["threatens_consequences"],
        asks_for_secrecy=data["asks_for_secrecy"],
        claimed_sender_role=data["claimed_sender_role"],
        addresses_automated_analysis=data["addresses_automated_analysis"],
    )
