"""Verify the Microsoft Entra ID access token that the Outlook add-in sends.

The add-in gets the token through nested app authentication (NAA). The
token is the only proof of who is reporting, so every check below is
required, and a token that fails any of them is refused:

- Signed with RS256 by a key Microsoft publishes for OUR tenant. Any other
  algorithm is refused before the signature is checked (no "none", no HMAC
  with the public key as the secret).
- Issued by our tenant: both the "iss" URL and the "tid" claim.
- Issued for our API: "aud" is our app registration's client ID. Microsoft
  says to reject a token whose audience does not match.
- A v2.0 token, still valid (exp, nbf, with one minute of clock leeway).
- Carries the scope the add-in asks for, so a token our app received for
  some other purpose is not accepted here.

The reporter's address comes from "preferred_username". Microsoft notes
that this claim can change and should not drive authorization on its own.
Here it is only used together with the tenant check: inside one tenant only
the organization's admins can change a username. It is then matched against
ALLOWED_SENDERS, and the verdict is mailed to that address, so a reporter
can only ever cause mail to their own mailbox.

The signing keys are fetched from Microsoft and cached. A token naming an
unknown key triggers at most one refetch every few minutes, so junk tokens
cannot make the server hammer Microsoft.
"""

from __future__ import annotations

import json
import logging
import re
import threading
import time
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass

import jwt

log = logging.getLogger("emailcheck.report")

GUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
SCOPE_NAME = re.compile(r"^[A-Za-z][A-Za-z0-9._-]{0,63}$")

KEYS_CACHE_SECONDS = 6 * 3600
MIN_REFETCH_SECONDS = 300
CLOCK_LEEWAY_SECONDS = 60
FETCH_TIMEOUT_SECONDS = 10
MAX_TOKEN_CHARS = 16_384


class InvalidToken(Exception):
    """The token is missing, malformed, forged, expired or not for us."""


@dataclass(frozen=True)
class Reporter:
    address: str  # lower-cased, from preferred_username
    object_id: str  # "oid": the user's immutable id, for logs


def keys_url(tenant_id: str) -> str:
    return f"https://login.microsoftonline.com/{tenant_id}/discovery/v2.0/keys"


def issuer(tenant_id: str) -> str:
    return f"https://login.microsoftonline.com/{tenant_id}/v2.0"


def fetch_json(url: str) -> dict:
    request = urllib.request.Request(url, headers={"Accept": "application/json"})
    with urllib.request.urlopen(request, timeout=FETCH_TIMEOUT_SECONDS) as response:  # noqa: S310 - fixed https URL
        return json.loads(response.read(1_000_000))


class EntraTokenVerifier:
    def __init__(
        self,
        *,
        tenant_id: str,
        client_id: str,
        scope: str,
        fetch: Callable[[str], dict] = fetch_json,
        clock: Callable[[], float] = time.time,
    ) -> None:
        tenant_id, client_id = tenant_id.lower(), client_id.lower()
        if not GUID.match(tenant_id):
            raise ValueError("tenant ID must be a GUID")
        if not GUID.match(client_id):
            raise ValueError("client ID must be a GUID")
        if not SCOPE_NAME.match(scope):
            raise ValueError("scope must be a plain name such as Report.Submit")
        self.tenant_id = tenant_id
        self.client_id = client_id
        self.scope = scope
        self._fetch = fetch
        self._clock = clock
        self._lock = threading.Lock()
        self._keys: dict[str, jwt.PyJWK] = {}
        self._fetched_at: float | None = None
        self._attempted_at: float | None = None

    def verify(self, token: str) -> Reporter:
        if not token or len(token) > MAX_TOKEN_CHARS:
            raise InvalidToken("missing or oversized token")
        try:
            header = jwt.get_unverified_header(token)
        except jwt.PyJWTError as exc:
            raise InvalidToken("malformed token") from exc
        if header.get("alg") != "RS256":
            raise InvalidToken("unexpected signing algorithm")
        kid = header.get("kid")
        if not isinstance(kid, str) or not kid:
            raise InvalidToken("token names no signing key")

        key = self._key(kid)
        try:
            claims = jwt.decode(
                token,
                key.key,
                algorithms=["RS256"],
                audience=self.client_id,
                issuer=issuer(self.tenant_id),
                # Expiry is checked below against our own clock, which the
                # tests control; PyJWT would read the system clock.
                options={
                    "require": ["exp", "nbf", "iat", "iss", "aud", "tid", "oid", "ver", "scp"],
                    "verify_exp": False,
                    "verify_nbf": False,
                    "verify_iat": False,
                },
            )
        except jwt.PyJWTError as exc:
            raise InvalidToken(f"token rejected: {type(exc).__name__}") from exc

        now = self._clock()
        try:
            expires, not_before = float(claims["exp"]), float(claims["nbf"])
        except (TypeError, ValueError):
            raise InvalidToken("token times are not numbers") from None
        if now > expires + CLOCK_LEEWAY_SECONDS:
            raise InvalidToken("token expired")
        if now < not_before - CLOCK_LEEWAY_SECONDS:
            raise InvalidToken("token not valid yet")

        if str(claims.get("tid", "")).lower() != self.tenant_id:
            raise InvalidToken("token is from another tenant")
        if claims.get("ver") != "2.0":
            raise InvalidToken("not a v2.0 token")
        scopes = str(claims.get("scp", "")).split()
        if self.scope not in scopes:
            raise InvalidToken("token lacks the report scope")
        address = str(claims.get("preferred_username", "")).strip().lower()
        if address.count("@") != 1 or address.startswith("@") or address.endswith("@"):
            raise InvalidToken("token carries no usable email address")
        return Reporter(address=address, object_id=str(claims["oid"]))

    def _key(self, kid: str) -> jwt.PyJWK:
        with self._lock:
            now = self._clock()
            needed = (
                self._fetched_at is None
                or now - self._fetched_at > KEYS_CACHE_SECONDS
                or kid not in self._keys
            )
            allowed = self._attempted_at is None or now - self._attempted_at >= MIN_REFETCH_SECONDS
            if needed and allowed:
                self._refresh(now)
            key = self._keys.get(kid)
        if key is None:
            raise InvalidToken("unknown signing key")
        return key

    def _refresh(self, now: float) -> None:
        self._attempted_at = now
        try:
            document = self._fetch(keys_url(self.tenant_id))
            keys: dict[str, jwt.PyJWK] = {}
            for entry in document.get("keys", []):
                if entry.get("kty") != "RSA" or entry.get("use", "sig") != "sig" or not entry.get("kid"):
                    continue
                keys[entry["kid"]] = jwt.PyJWK(entry, algorithm="RS256")
        except Exception:  # noqa: BLE001 - keep the old keys if Microsoft is unreachable
            log.exception("could not fetch Microsoft signing keys")
            return
        self._keys = keys
        self._fetched_at = now
