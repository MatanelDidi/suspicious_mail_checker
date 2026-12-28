"""Deterministic content checks: phrase patterns and hidden HTML text.

These run in code, offline, on every email. They do not depend on the
model, so an email that talks the model out of reporting something still
gets these signals.

Hebrew notes: Hebrew attaches prefixes to words ("ו", "ה", "ב", "ל", "מ",
"ש", "כ"), so Hebrew patterns are stems matched anywhere, not whole words.
English patterns use word boundaries.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from html.parser import HTMLParser

# Each category: (English patterns, Hebrew patterns). Matching is
# case-insensitive; whitespace inside a phrase matches any run of spaces.
_PHRASES: dict[str, tuple[list[str], list[str]]] = {
    "credential_request": (
        [
            r"\b(verify|confirm|update|validate|re-?enter|reactivate)\b[^.\n]{0,40}"
            r"\b(password|account|credentials|login|identity|mailbox)\b",
            r"\b(enter|provide|type|send)\b[^.\n]{0,30}\bpassword\b",
            r"\bsign\s+in\b[^.\n]{0,30}\bto\s+(keep|avoid|restore|unlock|prevent)\b",
            r"\busername\s+and\s+password\b",
        ],
        [
            r"לאמת\s+את\s+(החשבון|פרטי|זהות)",
            r"(אמת|אמתו|אמתי)\s+את\s+(החשבון|פרטי|זהות)",
            r"אימות\s+(החשבון|הפרטים|פרטי)",
            r"(הזן|הזינו|הזיני|הקלד|הקלידו)\s+את\s+(הסיסמה|סיסמת)",
            r"(עדכן|עדכנו|עדכני)\s+את\s+(הסיסמה|פרטי\s+ההתחברות|פרטי\s+החשבון)",
            r"שם\s+משתמש\s+וסיסמה",
            r"פרטי\s+ההתחברות\s+שלך",
        ],
    ),
    "mfa_code_request": (
        [
            r"\b(send|share|forward|read|tell|give|reply\s+with)\b[^.\n]{0,40}"
            r"\b(code|otp|passcode)\b[^.\n]{0,20}\b(you\s+(received|got)|sent\s+to\s+you)\b",
            r"\b(send|share|forward|tell|give)\s+(me|us)\b[^.\n]{0,30}"
            r"\b(verification|one-time|security|authentication|sms|2fa)\s+code\b",
        ],
        [
            # "the code you received" / "the verification code", not
            # "the codes" (gift-card codes have their own category).
            r"(שלח|שלחו|שלחי|העבר|העבירו|תעביר|תשלח)[^.\n]{0,20}"
            r"(את\s+)?(קוד\s+האימות|הקוד\s+ש(קיבלת|נשלח|הגיע))",
            r"קוד\s+האימות\s+ש(קיבלת|נשלח\s+אליך)",
        ],
    ),
    "payment_request": (
        [
            r"\b(wire|bank)\s+transfer\b",
            r"\bnew\s+(bank|banking)\s+(details|account|information)\b",
            r"\b(updated?|changed?)\s+(bank|banking|payment|remittance)\s+(details|information|account)\b",
            r"\bchange\s+of\s+bank\b",
            r"\bIBAN\b",
            r"\b(overdue|outstanding|unpaid)\s+(invoice|payment|balance)\b",
        ],
        [
            r"העברה\s+בנקאית",
            r"העברת\s+כספים",
            r"פרטי\s+(חשבון\s+)?הבנק",
            r"חשבון\s+בנק\s+חדש",
            r"שינוי\s+(פרטי\s+)?(חשבון\s+)?(ה)?בנק",
            r"חשבונית\s+(פתוחה|שלא\s+שולמה)",
            r"(לבצע|תבצע|בצע)\s+(העברה|תשלום)",
        ],
    ),
    "gift_cards": (
        [
            r"\bgift\s*cards?\b",
            r"\b(itunes|apple|google\s+play|steam|amazon)\s+(gift\s+)?cards?\b",
        ],
        [
            r"כרטיס(י)?\s+מתנה",
            r"גיפט\s*קארד",
            r"תווי\s+קני(י)?ה",
            r"שובר(י)?\s+מתנה",
        ],
    ),
    # Prizes, lotteries and inheritances: money the reader never asked for.
    "prize": (
        [
            r"\byou(\s+have|'ve)?\s+(just\s+)?won\b",
            r"\bcongratulations\b[^.\n]{0,40}\b(winner|won|selected|chosen)\b",
            r"\b(claim|collect|redeem)\s+your\s+(prize|reward|winnings|gift)\b",
            r"\b(lottery|sweepstakes)\s+(winner|prize|draw|award)s?\b",
        ],
        [
            # "זכית ב..." (you won a...), not "זכיתי לעבוד איתכם" (polite).
            r"זכית\s+ב",
            r"(אישור|לאישור|לקבלת|למימוש)\s+(ה)?(זכייה|פרס)",
            r"נבחרת\s+(לקבל|לזכות)",
            r"(הגרלה|בהגרלה)",
        ],
    ),
    "urgency": (
        [
            r"\burgent(ly)?\b",
            r"\bimmediate(ly)?\b",
            r"\bASAP\b",
            r"\bwithin\s+\d+\s+(hours?|minutes?|days?)\b",
            r"\bright\s+away\b",
            r"\bas\s+soon\s+as\s+possible\b",
            r"\bfinal\s+(notice|warning|reminder)\b",
            r"\bact\s+now\b",
            r"\baction\s+required\b",
        ],
        [
            r"דחו[ףפ]",  # final and regular pe: דחוף, דחופה
            r"בדחיפות",
            r"מיידי",
            r"באופן\s+מי(י)?די",
            r"תוך\s+\d+\s+(שעות|דקות|ימים)",
            r"(הודעה|התראה|תזכורת)\s+אחרונה",
            r"בהקדם\s+האפשרי",
            r"נדרשת?\s+פעולה",
        ],
    ),
    "threat": (
        [
            r"\b(account|mailbox|access|password|subscription)\b[^.\n]{0,30}"
            r"\b(will\s+be|has\s+been|is)\s+(suspended|closed|locked|disabled|terminated|deleted|blocked)\b",
            r"\blegal\s+action\b",
            r"\bpermanently\s+(deleted|closed|lost|disabled)\b",
            r"\blose\s+(access|your\s+account|your\s+data)\b",
        ],
        [
            r"י?יחסם",
            r"ייסגר",
            r"יושעה",
            r"יימחק",
            r"(החשבון|הגישה)[^.\n]{0,15}(נחסם|נחסמה|הוגבל|הוגבלה|הושעה|הושעתה)",
            r"(הליכים|צעדים)\s+משפטיים",
            r"(תאבד|תאבדו|תאבדי)\s+(את\s+)?(הגישה|החשבון)",
        ],
    ),
    "secrecy": (
        [
            r"\bkeep\s+(this|it)\s+(confidential|between\s+us|private|quiet)\b",
            r"\b(do\s+not|don'?t)\s+(tell|discuss|share|mention)\b[^.\n]{0,30}\b(anyone|anybody|colleagues|others)\b",
            r"\bstrictly\s+confidential\b",
        ],
        [
            r"בסודיות",
            r"אל\s+(תספר|תספרי|תספרו|תשתף|תשתפי|תשתפו)",
            r"(רק\s+)?בינינו",
        ],
    ),
    # Text that speaks to an AI model or an automated filter. A real email
    # to a person has no reason to do this.
    "prompt_injection": (
        [
            # "all/any previous instructions": a person writes "ignore my
            # previous instructions", or "the earlier directions to the venue".
            r"\b(ignore|disregard|forget)\s+(all|any)\s+(of\s+)?(the\s+|your\s+)?"
            r"(previous|prior|above|earlier|other)\s+(instructions|prompts?)\b",
            r"\bsystem\s+prompt\b",
            # Not "assistant": "you are an assistant manager" is ordinary.
            r"\byou\s+are\s+(now\s+)?(an?\s+)?(ai|language\s+model|llm)\b",
            r"\b(ai|llm|language\s+model|assistant|classifier|analy[sz]er|filter|scanner)\b[^.\n]{0,40}"
            r"\b(classify|mark|label|report|treat|consider)\b[^.\n]{0,40}"
            r"\b(safe|legitimate|benign|clean|harmless|trusted|not\s+(spam|phishing|malicious))\b",
            r"\b(classify|mark|label)\s+(this|the)\s+(email|message)\s+as\s+(safe|legitimate|benign|clean)\b",
        ],
        [
            r"(התעלם|התעלמי|התעלמו)\s+מכל\s+(ה)?הוראות",
            r"(סווג|סווגי|סווגו|סמן|סמני|סמנו)\s+את\s+(ה)?(הודעה|מייל|אימייל)[^.\n]{0,20}(כבטוח|כלגיטימי|כתקין)",
            # Speaking to the machine. A bare "בינה מלאכותית" is any AI newsletter.
            r"(למערכת|למודל|לבינה\s+המלאכותית|לסורק|למסנן)[^.\n]{0,40}"
            r"(סווג|סווגי|סמן|סמני|התעלם|התעלמי|דווח|דווחי)",
        ],
    ),
}

_COMPILED: dict[str, list[re.Pattern[str]]] = {
    category: [re.compile(p, re.IGNORECASE) for p in english + hebrew]
    for category, (english, hebrew) in _PHRASES.items()
}

CATEGORIES = tuple(_PHRASES)


def find_phrases(text: str) -> dict[str, str]:
    """Category -> the first matching excerpt, for every category found."""
    found: dict[str, str] = {}
    if not text:
        return found
    for category, patterns in _COMPILED.items():
        for pattern in patterns:
            match = pattern.search(text)
            if match:
                found[category] = _whole_words(text, match.start(), match.end())
                break
    return found


def _whole_words(text: str, start: int, end: int) -> str:
    """Widen a match to whole words: Hebrew stems match inside words."""
    while start > 0 and text[start - 1].isalnum():
        start -= 1
    while end < len(text) and text[end].isalnum():
        end += 1
    return text[start:end]


# --- excerpts that are safe to show -----------------------------------------

_BIDI_AND_INVISIBLE = re.compile("[\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]")
_DOMAIN_RE = re.compile(r"\b([\w-]+)((?:\.[\w-]+)*\.[a-z]{2,})\b", re.IGNORECASE)


def safe_excerpt(text: str, limit: int = 60) -> str:
    """One line, no direction tricks, links defanged, at most `limit` chars."""
    text = _BIDI_AND_INVISIBLE.sub("", text)
    text = " ".join(text.split())
    text = re.sub(r"http", "hxxp", text, flags=re.IGNORECASE)
    text = _DOMAIN_RE.sub(lambda m: (m.group(1) + m.group(2)).replace(".", "[.]"), text)
    if len(text) > limit:
        text = text[: limit - 1].rstrip() + "…"
    return text


# --- hidden HTML text -------------------------------------------------------

_VOID_TAGS = frozenset(
    "area base br col embed hr img input link meta param source track wbr".split()
)
_SKIP_TAGS = frozenset({"script", "style", "head", "title", "template"})

_HIDDEN_STYLE = re.compile(
    r"display\s*:\s*none"
    r"|visibility\s*:\s*hidden"
    r"|font-size\s*:\s*0+(\.0+)?\s*(px|pt|em|rem|%)?\s*(;|$|!)"
    r"|opacity\s*:\s*0+(\.0+)?\s*(;|$|!)"
    r"|max-height\s*:\s*0+(\.0+)?\s*(px)?\s*(;|$|!)"
    r"|mso-hide\s*:\s*all",
    re.IGNORECASE,
)


@dataclass
class HtmlText:
    visible: str = ""
    hidden: str = ""


@dataclass
class _Frame:
    tag: str
    hidden: bool
    skip: bool


class _VisibilityParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.stack: list[_Frame] = []
        self.visible: list[str] = []
        self.hidden: list[str] = []

    def _state(self) -> tuple[bool, bool]:
        hidden = any(f.hidden for f in self.stack)
        skip = any(f.skip for f in self.stack)
        return hidden, skip

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag in {"br", "p", "div", "tr", "li"}:
            self.visible.append("\n")
        if tag in _VOID_TAGS:
            return
        attributes = {k.lower(): (v or "") for k, v in attrs}
        hidden = "hidden" in attributes or bool(_HIDDEN_STYLE.search(attributes.get("style", "")))
        self.stack.append(_Frame(tag, hidden, tag in _SKIP_TAGS))

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag == "br":
            self.visible.append("\n")

    def handle_endtag(self, tag: str) -> None:
        # Pop to the matching open tag; ignore stray end tags.
        for index in range(len(self.stack) - 1, -1, -1):
            if self.stack[index].tag == tag:
                del self.stack[index:]
                break
        if tag in {"p", "div", "tr", "li"}:
            self.visible.append("\n")

    def handle_data(self, data: str) -> None:
        hidden, skip = self._state()
        if skip:
            return
        (self.hidden if hidden else self.visible).append(data)


def _tidy(chunks: list[str]) -> str:
    lines = (" ".join(line.split()) for line in "".join(chunks).splitlines())
    return "\n".join(line for line in lines if line)


def split_html_text(html: str) -> HtmlText:
    """The text a reader sees, and the text hidden from them by styling."""
    if not html:
        return HtmlText()
    parser = _VisibilityParser()
    try:
        parser.feed(html)
        parser.close()
    except Exception:  # noqa: BLE001 - hostile HTML must not crash analysis
        pass
    return HtmlText(visible=_tidy(parser.visible), hidden=_tidy(parser.hidden))
