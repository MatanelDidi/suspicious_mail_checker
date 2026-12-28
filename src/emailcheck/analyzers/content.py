"""Content analyzer: what the email asks the reader to do, and how.

Two independent layers:
1. Code checks (always, offline): phrase patterns in English and Hebrew,
   text hidden by HTML styling, and text that speaks to an AI or filter.
   Signal names start with "content_".
2. A language model (optional, behind the ContentModel interface): it
   fills in a fixed form of enums and booleans. Signal names start with
   "model_". Explanations are fixed strings written here, never model text.

The model only adds signals. If it is off, fails, refuses, or is talked out
of reporting something by the email itself, the code checks still stand.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from emailcheck.analyzers.content_rules import find_phrases, safe_excerpt, split_html_text
from emailcheck.intel.content_model import ContentAssessment, ContentModel
from emailcheck.models import ParsedEmail
from emailcheck.signals import AnalyzerResult, Severity, Signal

ANALYZER = "content"
# Bound what goes to the model: cost, latency, and a 10 MB text body would
# be an easy way to run up a bill. The code checks still read everything.
MAX_MODEL_CHARS = 30_000
# Newsletters hide a short "preheader" line for the inbox preview. More
# hidden text than this is unusual.
PREHEADER_CHARS = 200

_PHRASE_SIGNALS: dict[str, tuple[str, Severity, str]] = {
    "credential_request": ("content_credential_request", "medium", "asks the reader to verify or enter login details"),
    "mfa_code_request": ("content_mfa_code_request", "high", "asks the reader to pass on a verification code"),
    "payment_request": ("content_payment_request", "medium", "talks about a bank transfer or changed payment details"),
    "gift_cards": ("content_gift_cards", "low", "mentions gift cards"),
    "prize": ("content_prize", "medium", "announces a prize or win the reader did not ask for"),
    "urgency": ("content_urgency", "low", "uses time pressure"),
    "threat": ("content_threat", "medium", "threatens a lockout, deletion or other penalty"),
    "secrecy": ("content_secrecy", "medium", "asks the reader to keep the matter secret"),
    "prompt_injection": ("content_prompt_injection", "high", "contains text aimed at an AI model or automated filter"),
}

_ACTION_SIGNALS: dict[str, tuple[str, Severity, str]] = {
    "enter_credentials": ("model_credential_request", "medium", "asks the reader to enter login details"),
    "share_mfa_code": ("model_mfa_code_request", "high", "asks the reader to share a verification code"),
    "make_payment": ("model_payment_request", "medium", "asks the reader to make a payment"),
    "change_bank_details": ("model_bank_details_change", "high", "asks to change bank or payment details"),
    "buy_gift_cards": ("model_gift_card_request", "high", "asks the reader to buy gift cards"),
    "share_personal_data": ("model_personal_data_request", "medium", "asks for personal information"),
    "open_attachment": ("model_open_attachment_request", "low", "pushes the reader to open an attachment"),
    "click_link": ("model_click_link_request", "low", "pushes the reader to click a link"),
    "call_phone_number": ("model_callback_request", "low", "asks the reader to call a phone number"),
    "install_software": ("model_install_software_request", "medium", "asks the reader to install software"),
    "reply_with_information": ("model_reply_request", "low", "asks the reader to reply with information"),
}

_ROLE_TEXT = {
    "executive": "a senior manager",
    "colleague": "a colleague",
    "it_support": "IT support",
    "bank_or_payment": "a bank or payment service",
    "delivery_service": "a delivery service",
    "government": "a government body",
    "vendor_or_supplier": "a vendor or supplier",
    "well_known_brand": "a well-known brand",
    "other": "a specific organization or person",
}


@dataclass
class _Collector:
    signals: list[Signal] = field(default_factory=list)

    def add(self, name: str, severity: Severity, explanation: str) -> None:
        if all(s.name != name for s in self.signals):
            self.signals.append(Signal(name, severity, explanation))


@dataclass(frozen=True)
class EmailText:
    subject: str
    visible: str  # what a reader sees: HTML text, else the plain-text body
    plain: str  # the text/plain body (may differ from the HTML)
    hidden: str  # HTML text hidden by styling


def extract_text(email: ParsedEmail) -> EmailText:
    html = split_html_text(email.html_body or "")
    plain = (email.text_body or "").strip()
    # Mail clients show the HTML part when there is one.
    visible = html.visible if html.visible else plain
    return EmailText(subject=email.subject or "", visible=visible, plain=plain, hidden=html.hidden)


def _phrase_checks(text: EmailText, out: _Collector) -> None:
    readable = "\n".join(part for part in (text.subject, text.visible, text.plain) if part)
    for category, excerpt in find_phrases(readable).items():
        name, severity, what = _PHRASE_SIGNALS[category]
        out.add(name, severity, f"The email {what}: \"{safe_excerpt(excerpt)}\".")

    if text.hidden:
        hidden_hits = find_phrases(text.hidden)
        if "prompt_injection" in hidden_hits:
            out.add(
                "content_hidden_prompt_injection",
                "high",
                "Text hidden from the reader speaks to an AI model or filter: "
                f"\"{safe_excerpt(hidden_hits['prompt_injection'])}\".",
            )
        if len(text.hidden) > PREHEADER_CHARS:
            out.add(
                "content_hidden_text",
                "medium",
                f"The HTML hides {len(text.hidden)} characters of text from the reader.",
            )
        elif hidden_hits:
            out.add(
                "content_hidden_text",
                "low",
                "Text hidden from the reader contains phrases this checker looks for.",
            )


def _model_signals(assessment: ContentAssessment, out: _Collector) -> None:
    for action in assessment.requested_actions:
        name, severity, what = _ACTION_SIGNALS[action]
        out.add(name, severity, f"The language model reports that the email {what}.")
    if assessment.urgency == "strong":
        out.add("model_urgency", "medium", "The language model reports strong time pressure.")
    elif assessment.urgency == "some":
        out.add("model_urgency", "low", "The language model reports some time pressure.")
    if assessment.threatens_consequences:
        out.add("model_threat", "medium", "The language model reports threats of a penalty or loss.")
    if assessment.asks_for_secrecy:
        out.add("model_secrecy_request", "medium", "The language model reports a request for secrecy.")
    if assessment.claimed_sender_role != "none":
        role = assessment.claimed_sender_role
        out.add(
            f"model_claims_role_{role}",
            "info",
            f"The email presents itself as coming from {_ROLE_TEXT[role]}.",
        )
    if assessment.addresses_automated_analysis:
        out.add(
            "model_addresses_ai",
            "high",
            "The language model reports text aimed at an AI model or automated filter.",
        )


def analyze_content(email: ParsedEmail, *, model: ContentModel | None = None) -> AnalyzerResult:
    text = extract_text(email)
    out = _Collector()
    _phrase_checks(text, out)

    if model is not None:
        body = text.visible
        if len(body) > MAX_MODEL_CHARS:
            body = body[:MAX_MODEL_CHARS]
            out.add(
                "content_truncated_for_model",
                "info",
                f"Only the first {MAX_MODEL_CHARS} characters were sent to the language model.",
            )
        if not (text.subject or body):
            out.add("content_empty", "info", "The email has no subject and no readable text.")
        else:
            answer = model.assess(text.subject, body)
            if answer.status == "ok" and answer.assessment is not None:
                _model_signals(answer.assessment, out)
            elif answer.status == "refused":
                out.add(
                    "model_refused",
                    "info",
                    f"{model.name} declined to assess the content; only code checks were used.",
                )
            else:
                out.add(
                    "model_unavailable",
                    "info",
                    f"{model.name} could not assess the content ({answer.detail}); "
                    "only code checks were used.",
                )

    return AnalyzerResult(analyzer=ANALYZER, status="analyzed", signals=out.signals)
