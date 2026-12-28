"""The Hebrew reply to the employee who forwarded an email.

What goes in, and what never does:
- In: the verdict, what to do now, the reasons (fixed Hebrew text per rule
  and per signal), and what could not be checked.
- In, cleaned: the checked email's subject, so the employee knows which
  email this is about. Direction characters are removed, links are
  defanged and it is shortened.
- Never: other text from the email, the English explanations (they quote
  the email), links from the email, or any text from the language model.

The reply is marked as automatic (RFC 3834 "Auto-Submitted"), so a
well-behaved auto-responder on the employee's side will not answer it.
"""

from __future__ import annotations

import html
from datetime import datetime
from email.message import EmailMessage
from email.utils import format_datetime, make_msgid

from emailcheck.analyzers.content_rules import safe_excerpt
from emailcheck.service import hebrew
from emailcheck.verdict import Verdict

MAX_SIGNALS_PER_REASON = 4


def _base(
    *, reply_from: str, to: str, subject: str, in_reply_to: str | None, now: datetime
) -> EmailMessage:
    msg = EmailMessage()
    msg["From"] = reply_from
    msg["To"] = to
    msg["Subject"] = subject
    msg["Date"] = format_datetime(now)
    msg["Message-ID"] = make_msgid(domain=reply_from.rpartition("@")[2] or None)
    if in_reply_to:
        msg["In-Reply-To"] = in_reply_to
        msg["References"] = in_reply_to
    msg["Auto-Submitted"] = "auto-replied"
    msg["X-Auto-Response-Suppress"] = "All"  # Exchange / Outlook auto-replies
    return msg


# A list item: its text, and optional sub-items shown under it.
Item = str | tuple[str, list[str]]


def _render(sections: list[tuple[str | None, list[Item]]]) -> tuple[str, str]:
    """(plain text, HTML) from titled sections of items. Every line is escaped."""
    text_parts: list[str] = []
    html_parts: list[str] = []
    for title, lines in sections:
        if not lines:
            continue
        if title:
            text_parts.append(title)
            html_parts.append(f"<p><strong>{html.escape(title)}</strong></p>")
        if title is None:
            text_parts.extend(lines)
            html_parts.extend(f"<p>{html.escape(line)}</p>" for line in lines)
        else:
            items = []
            for item in lines:
                line, children = (item, []) if isinstance(item, str) else item
                text_parts.append(f"- {line}")
                text_parts.extend(f"    • {child}" for child in children)
                sub = "".join(f"<li>{html.escape(c)}</li>" for c in children)
                items.append(f"<li>{html.escape(line)}{f'<ul>{sub}</ul>' if sub else ''}</li>")
            html_parts.append(f"<ul>{''.join(items)}</ul>")
        text_parts.append("")
    text = "\n".join(text_parts).rstrip() + "\n"
    body = "\n".join(html_parts)
    page = (
        '<!DOCTYPE html><html dir="rtl" lang="he"><head><meta charset="utf-8"></head>'
        f'<body dir="rtl" style="font-family: Arial, sans-serif; text-align: right;">{body}</body></html>'
    )
    return text, page


def _reason_items(verdict: Verdict) -> list[Item]:
    items: list[Item] = []
    for reason in verdict.reasons:
        details: list[str] = []
        for signal in reason.signals[:MAX_SIGNALS_PER_REASON]:
            text = hebrew.signal_text(signal.name)
            if text not in details and text != hebrew.GENERIC_SIGNAL:
                details.append(text)
        items.append((hebrew.RULES.get(reason.rule, hebrew.GENERIC_SIGNAL), details))
    return items


def compose_verdict_reply(
    *,
    verdict: Verdict,
    checked_subject: str,
    reply_from: str,
    to: str,
    in_reply_to: str | None,
    now: datetime,
    security_contact: str = "",
    via_button: bool = False,
) -> EmailMessage:
    headline = hebrew.HEADLINES[verdict.level]
    action = "שדיווחתם עליה" if via_button else "שהעברתם"
    subject_line = safe_excerpt(checked_subject, limit=80) or "(ללא נושא)"
    caveats = [hebrew.CAVEATS[c.id] for c in verdict.caveats if c.id in hebrew.CAVEATS]
    footer = [hebrew.AUTOMATED_NOTE]
    if security_contact:
        footer.append(f"צוות אבטחת המידע: {security_contact}")

    text, page = _render(
        [
            (None, ["שלום,", f"בדקנו את ההודעה {action}: \"{subject_line}\"", f"התוצאה: {headline}."]),
            ("מה לעשות עכשיו:", hebrew.ADVICE[verdict.level]),
            ("למה:", _reason_items(verdict)),
            ("לתשומת לבכם:", caveats),
            (None, footer),
        ]
    )
    msg = _base(
        reply_from=reply_from,
        to=to,
        subject=f"תוצאת בדיקה: {headline}",
        in_reply_to=in_reply_to,
        now=now,
    )
    msg.set_content(text, charset="utf-8")
    msg.add_alternative(page, subtype="html", charset="utf-8")
    return msg


def compose_failure_reply(
    *, reply_from: str, to: str, in_reply_to: str | None, now: datetime, security_contact: str = ""
) -> EmailMessage:
    footer = [hebrew.AUTOMATED_NOTE]
    if security_contact:
        footer.append(f"צוות אבטחת המידע: {security_contact}")
    text, page = _render([(None, ["שלום,", *hebrew.FAILURE]), (None, footer)])
    msg = _base(
        reply_from=reply_from,
        to=to,
        subject="תוצאת בדיקה: הבדיקה לא הושלמה",
        in_reply_to=in_reply_to,
        now=now,
    )
    msg.set_content(text, charset="utf-8")
    msg.add_alternative(page, subtype="html", charset="utf-8")
    return msg
