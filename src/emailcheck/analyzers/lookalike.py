"""Does a domain imitate one we care about?

Three tricks are covered:
- homoglyphs: "c0ntoso", Cyrillic "соntoso", "rn" for "m"
- typos: one character added, removed, swapped or changed
- the real name used as a subdomain or inside a longer name:
  "contoso-bank.example.secure-login.example", "contoso-bank-login.example"
"""

from __future__ import annotations

import unicodedata
from dataclasses import dataclass
from typing import Literal

from emailcheck.analyzers.domains import normalize, org_domain

# Characters that look like Latin letters. Not exhaustive: the Unicode
# confusables table has thousands; these are the ones seen in phishing.
_CONFUSABLES = {
    # Cyrillic
    "а": "a", "в": "b", "е": "e", "к": "k", "м": "m", "н": "h", "о": "o", "р": "p",
    "с": "c", "т": "t", "у": "y", "х": "x", "і": "i", "ј": "j", "ԁ": "d", "ѕ": "s",
    "ӏ": "l", "ԛ": "q", "ԝ": "w", "ɡ": "g",
    # Greek
    "α": "a", "β": "b", "ε": "e", "ι": "i", "κ": "k", "ν": "v", "ο": "o", "ρ": "p",
    "τ": "t", "υ": "u", "χ": "x",
    # Digits and lookalike ASCII
    "0": "o", "1": "l", "3": "e", "5": "s", "i": "l", "|": "l",
}
_MULTI_CHAR = (("rn", "m"), ("vv", "w"), ("cl", "d"))

MatchKind = Literal["homoglyph", "typo", "brand_in_subdomain", "brand_in_name"]


@dataclass(frozen=True)
class LookalikeMatch:
    kind: MatchKind
    protected: str  # the domain being imitated


def skeleton(text: str) -> str:
    text = unicodedata.normalize("NFKC", text).lower()
    text = "".join(_CONFUSABLES.get(ch, ch) for ch in text)
    for many, one in _MULTI_CHAR:
        text = text.replace(many, one)
    return text.replace("-", "")


def damerau_levenshtein(a: str, b: str) -> int:
    """Edit distance counting a swap of neighbours as one edit."""
    prev2: list[int] = []
    prev = list(range(len(b) + 1))
    for i in range(1, len(a) + 1):
        cur = [i] + [0] * len(b)
        for j in range(1, len(b) + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                cur[j] = min(cur[j], prev2[j - 2] + 1)
        prev2, prev = prev, cur
    return prev[len(b)]


def _name_label(domain: str) -> str:
    """"login.contoso-bank.co.il" -> "contoso-bank"."""
    return org_domain(domain).split(".")[0]


def find_lookalike(domain: str, protected: frozenset[str]) -> LookalikeMatch | None:
    domain = normalize(domain)
    org = org_domain(domain)
    label = _name_label(domain)
    subdomain_part = domain[: -len(org)].rstrip(".") if domain != org else ""

    for target in sorted(protected):
        target = normalize(target)
        target_org = org_domain(target)
        if org == target_org:
            return None  # it IS the protected organization
        target_label = _name_label(target)
        if len(target_label) < 4:
            continue  # too short to compare without false positives

        if skeleton(label) == skeleton(target_label):
            return LookalikeMatch("homoglyph", target)
        distance = damerau_levenshtein(label, target_label)
        if distance == 1 or (distance == 2 and len(target_label) >= 10):
            return LookalikeMatch("typo", target)
        if target_org in subdomain_part or target_label in subdomain_part.split("."):
            return LookalikeMatch("brand_in_subdomain", target)
        if len(target_label) >= 5 and target_label in label:
            return LookalikeMatch("brand_in_name", target)
    return None


def mixed_scripts(host_unicode: str) -> bool:
    """True if one label mixes writing systems (e.g. Latin + Cyrillic)."""
    for label in host_unicode.split("."):
        scripts = set()
        for ch in label:
            if ch.isalpha():
                name = unicodedata.name(ch, "UNKNOWN")
                scripts.add(name.split()[0])
        if len(scripts) > 1:
            return True
    return False
