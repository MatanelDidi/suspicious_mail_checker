"""Domain helpers shared by analyzers.

Organizational domain: the registrable part of a name ("contoso.example" for
"mail.eu.contoso.example"). Doing this exactly needs the Public Suffix List.
This module uses an approximation that is right for common gTLDs and for
ccTLDs with a second level such as .co.il / .ac.il / .co.uk. Swap in a PSL
library later if real mail shows this is not good enough.
"""

from __future__ import annotations

# Second-level labels under two-letter ccTLDs that act as public suffixes.
_CC_SECOND_LEVEL = frozenset(
    {"co", "ac", "org", "net", "gov", "com", "edu", "muni", "idf", "k12", "ltd", "plc", "or", "ne", "go"}
)

# Free mailbox providers: anyone can register an address there.
FREEMAIL_DOMAINS = frozenset(
    {
        "gmail.com",
        "googlemail.com",
        "outlook.com",
        "hotmail.com",
        "live.com",
        "msn.com",
        "yahoo.com",
        "ymail.com",
        "aol.com",
        "icloud.com",
        "me.com",
        "proton.me",
        "protonmail.com",
        "gmx.com",
        "gmx.net",
        "mail.com",
        "zoho.com",
        "yandex.com",
        "walla.co.il",
        "walla.com",
    }
)


def normalize(domain: str) -> str:
    return domain.strip().strip(".").lower()


def org_domain(domain: str) -> str:
    labels = normalize(domain).split(".")
    if len(labels) >= 3 and len(labels[-1]) == 2 and labels[-2] in _CC_SECOND_LEVEL:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def same_organization(a: str, b: str) -> bool:
    """True if two domains share an organizational domain."""
    a, b = normalize(a), normalize(b)
    if not a or not b:
        return False
    return a == b or org_domain(a) == org_domain(b)


def is_freemail(domain: str) -> bool:
    return normalize(domain) in FREEMAIL_DOMAINS


def parent_domains(domain: str) -> list[str]:
    """The domain and its parents, stopping above the organizational domain.

    "a.b.contoso.example" -> ["a.b.contoso.example", "b.contoso.example",
    "contoso.example"]. Used for the DMARC tree walk.
    """
    domain = normalize(domain)
    stop = org_domain(domain)
    result = [domain]
    while domain != stop and "." in domain:
        domain = domain.split(".", 1)[1]
        result.append(domain)
    return result
