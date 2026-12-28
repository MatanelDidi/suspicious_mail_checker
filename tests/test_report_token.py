"""Entra ID token verification, fully offline.

Tokens are signed with RSA keys generated here; the "Microsoft keys"
endpoint is a fake that serves their public halves.
"""

from __future__ import annotations

import json

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from emailcheck.report.token import (
    MIN_REFETCH_SECONDS,
    EntraTokenVerifier,
    InvalidToken,
    issuer,
    keys_url,
)

TENANT = "11111111-2222-3333-4444-555555555555"
OTHER_TENANT = "99999999-2222-3333-4444-555555555555"
CLIENT = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
SCOPE = "Report.Submit"
NOW = 1_800_000_000


def _key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


KEY = _key()
OTHER_KEY = _key()


def _jwk(private_key, kid: str) -> dict:
    jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(private_key.public_key()))
    jwk.update({"kid": kid, "use": "sig"})
    return jwk


class FakeKeys:
    def __init__(self, *jwks: dict) -> None:
        self.jwks = list(jwks)
        self.calls: list[str] = []
        self.fail = False

    def __call__(self, url: str) -> dict:
        self.calls.append(url)
        if self.fail:
            raise OSError("network down")
        return {"keys": self.jwks}


def _claims(**override) -> dict:
    claims = {
        "aud": CLIENT,
        "iss": issuer(TENANT),
        "tid": TENANT,
        "oid": "00000000-0000-0000-0000-00000000abcd",
        "ver": "2.0",
        "scp": SCOPE,
        "preferred_username": "Dana.Levi@Fabrikam.example",
        "iat": NOW - 60,
        "nbf": NOW - 60,
        "exp": NOW + 3600,
    }
    claims.update(override)
    return {k: v for k, v in claims.items() if v is not None}


def _token(private_key=KEY, kid="key-1", algorithm="RS256", **override) -> str:
    return jwt.encode(_claims(**override), private_key, algorithm=algorithm, headers={"kid": kid})


@pytest.fixture
def clock():
    class Clock:
        now = float(NOW)

        def __call__(self) -> float:
            return self.now

    return Clock()


@pytest.fixture
def keys():
    return FakeKeys(_jwk(KEY, "key-1"))


@pytest.fixture
def verifier(keys, clock):
    return EntraTokenVerifier(tenant_id=TENANT, client_id=CLIENT, scope=SCOPE, fetch=keys, clock=clock)


def test_valid_token_gives_lowercased_reporter(verifier, keys):
    reporter = verifier.verify(_token())
    assert reporter.address == "dana.levi@fabrikam.example"
    assert reporter.object_id.endswith("abcd")
    assert keys.calls == [keys_url(TENANT)]


def test_keys_are_cached(verifier, keys):
    verifier.verify(_token())
    verifier.verify(_token())
    assert len(keys.calls) == 1


@pytest.mark.parametrize(
    "override",
    [
        {"aud": "bbbbbbbb-bbbb-cccc-dddd-eeeeeeeeeeee"},  # issued for another app
        {"aud": f"api://{CLIENT}"},  # v1-style audience
        {"iss": issuer(OTHER_TENANT)},
        {"tid": OTHER_TENANT},
        {"iss": f"https://sts.windows.net/{TENANT}/"},  # v1 issuer
        {"ver": "1.0"},
        {"scp": "User.Read"},
        {"scp": "Report.SubmitX"},
        {"scp": None},
        {"exp": NOW - 120},  # expired beyond the leeway
        {"exp": "soon"},
        {"nbf": NOW + 600},  # not valid yet
        {"preferred_username": None},
        {"preferred_username": "not-an-address"},
        {"preferred_username": "a@b@c"},
        {"oid": None},
    ],
    ids=lambda o: ",".join(f"{k}={v}" for k, v in o.items()),
)
def test_tokens_that_are_not_for_us_are_refused(verifier, override):
    with pytest.raises(InvalidToken):
        verifier.verify(_token(**override))


def test_expiry_within_leeway_is_accepted(verifier):
    assert verifier.verify(_token(exp=NOW - 30)).address


def test_signature_from_another_key_is_refused(verifier):
    with pytest.raises(InvalidToken):
        verifier.verify(_token(private_key=OTHER_KEY))  # kid key-1, wrong key


def test_tampered_payload_is_refused(verifier):
    head, _payload, sig = _token().split(".")
    forged = jwt.encode(_claims(preferred_username="ceo@fabrikam.example"), OTHER_KEY, algorithm="RS256")
    with pytest.raises(InvalidToken):
        verifier.verify(".".join([head, forged.split(".")[1], sig]))


def test_unsigned_and_hmac_tokens_are_refused(verifier):
    unsigned = jwt.encode(_claims(), None, algorithm="none", headers={"kid": "key-1"})
    with pytest.raises(InvalidToken):
        verifier.verify(unsigned)
    hmac = jwt.encode(_claims(), "secret" * 8, algorithm="HS256", headers={"kid": "key-1"})
    with pytest.raises(InvalidToken):
        verifier.verify(hmac)


@pytest.mark.parametrize("junk", ["", "abc", "a.b.c", "x" * 20_000])
def test_junk_is_refused(verifier, junk):
    with pytest.raises(InvalidToken):
        verifier.verify(junk)


def test_unknown_key_refetch_is_rate_limited(verifier, keys, clock):
    verifier.verify(_token())
    for _ in range(5):
        with pytest.raises(InvalidToken):
            verifier.verify(_token(private_key=OTHER_KEY, kid="key-2"))
    assert len(keys.calls) == 1  # no refetch right after the first fetch

    # Microsoft rotates keys: after the wait, the new key is fetched once.
    keys.jwks.append(_jwk(OTHER_KEY, "key-2"))
    clock.now += MIN_REFETCH_SECONDS
    assert verifier.verify(_token(private_key=OTHER_KEY, kid="key-2")).address
    assert len(keys.calls) == 2


def test_old_keys_survive_a_failed_refresh(verifier, keys, clock):
    verifier.verify(_token())
    keys.fail = True
    clock.now += 7 * 3600  # cache is stale, refresh fails
    assert verifier.verify(_token(iat=clock.now, nbf=clock.now, exp=clock.now + 600)).address
    calls = len(keys.calls)
    verifier.verify(_token(iat=clock.now, nbf=clock.now, exp=clock.now + 600))
    assert len(keys.calls) == calls  # no retry storm while Microsoft is down


def test_keys_unreachable_from_the_start(keys, clock):
    keys.fail = True
    verifier = EntraTokenVerifier(tenant_id=TENANT, client_id=CLIENT, scope=SCOPE, fetch=keys, clock=clock)
    with pytest.raises(InvalidToken):
        verifier.verify(_token())


@pytest.mark.parametrize(
    "kwargs",
    [
        {"tenant_id": "common"},
        {"tenant_id": "organizations"},
        {"client_id": "not-a-guid"},
        {"scope": "api://x/Report.Submit"},
        {"scope": ""},
    ],
)
def test_bad_configuration_is_refused(kwargs):
    args = {"tenant_id": TENANT, "client_id": CLIENT, "scope": SCOPE} | kwargs
    with pytest.raises(ValueError):
        EntraTokenVerifier(**args)
