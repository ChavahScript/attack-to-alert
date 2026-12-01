"""T1.12, T1.13 and T1.15: the token verifier (SPEC 6.1 to 6.5). Keys are made in the test."""

from __future__ import annotations

import base64
import hashlib
import hmac
import itertools
import json
from collections.abc import Callable
from typing import Any

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from hypothesis import given, settings
from hypothesis import strategies as st

from tests.support import needs

needs("payables/tokens.py")

from payables.tokens import KeyStore, Policy, Rejected, Verified, verify  # noqa: E402
from tests.tokens.forge import (  # noqa: E402
    ATTACKER,
    AUDIENCE,
    CLIENTS,
    DROP,
    ISSUER,
    KEY,
    NOW,
    b64,
    claims,
    header,
    jwk,
    key_set,
    of_length,
    raw,
    sign,
    token,
)

POLICY = Policy(issuer=ISSUER, audience=AUDIENCE, clients=CLIENTS)
REASONS = (
    "too_large",
    "malformed",
    "alg",
    "crit",
    "typ",
    "unknown_key",
    "signature",
    "missing_claim",
    "issuer",
    "audience",
    "client",
    "expired",
    "not_yet_valid",
    "issued_in_future",
    "lifetime",
)


class Fetch:
    """The key set of the issuer, and how often it was asked for."""

    def __init__(self, *keys: dict[str, Any]) -> None:
        self.keys = list(keys) or [jwk(KEY, "k1", use="sig", alg="ES256")]
        self.count = 0

    def __call__(self) -> bytes:
        self.count += 1
        return key_set(*self.keys)


def result(text: str, now: int = NOW, keys: KeyStore | None = None) -> Verified | Rejected:
    return verify(text, now, keys or KeyStore(Fetch()), POLICY)


def reason(text: str, now: int = NOW) -> str:
    found = result(text, now)
    return found.reason if isinstance(found, Rejected) else "accepted"


def with_claims(**changes: Any) -> Callable[[], str]:
    return lambda: token(body=claims(**changes))


def with_header(**changes: Any) -> Callable[[], str]:
    return lambda: token(head=header(**changes))


def body_text(old: str, new: str) -> Callable[[], str]:
    """A signed payload in which one number is written in another way."""
    text = json.dumps(claims())
    assert text.count(old) == 1
    return lambda: raw(json.dumps(header()).encode(), text.replace(old, new).encode())


def none_alg() -> str:
    return f"{b64(json.dumps(header(alg='none')).encode())}.{b64(json.dumps(claims()).encode())}."


def hs256_with_public_key() -> str:
    pem = KEY.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    head, body = json.dumps(header(alg="HS256")).encode(), json.dumps(claims()).encode()
    signed = f"{b64(head)}.{b64(body)}"
    return f"{signed}.{b64(hmac.new(pem, signed.encode(), hashlib.sha256).digest())}"


TX: dict[str, tuple[tuple[Callable[[], str], ...], str]] = {
    "TX01": ((none_alg,), "alg"),
    "TX02": ((hs256_with_public_key,), "alg"),
    "TX03": ((lambda: token(key=ATTACKER),), "signature"),
    "TX04": ((with_claims(aud="reports-api"),), "audience"),
    "TX05": ((with_claims(iss="http://other:8081/"),), "issuer"),
    "TX06": ((with_claims(exp=NOW - 15, iat=NOW - 315),), "expired"),
    "TX07": ((with_claims(nbf=NOW + 16),), "not_yet_valid"),
    "TX08": ((with_claims(exp=DROP),), "missing_claim"),
    "TX09": ((with_header(typ="JWT"),), "typ"),
    "TX10": ((with_header(typ="rt+jwt"),), "typ"),
    "TX11": ((with_claims(azp="reports-web"),), "client"),
    "TX12": ((with_header(kid="zz"),), "unknown_key"),
    "TX13": ((lambda: token(header(jwk=jwk(ATTACKER, "k1")), key=ATTACKER),), "signature"),
    "TX14": (
        (lambda: token(header(jku="http://192.0.2.1/jwks.json"), key=ATTACKER),),
        "signature",
    ),
    "TX15": ((with_header(crit=["exp"]),), "crit"),
    "TX16": ((lambda: of_length(8193),), "too_large"),
    "TX17": ((token,), "accepted"),
    "TX18": ((with_claims(exp=NOW - 14, iat=NOW - 314),), "accepted"),
    "TX19": ((with_claims(nbf=NOW + 15),), "accepted"),
    "TX20": ((with_claims(iat=NOW + 15, exp=NOW + 315),), "accepted"),
    "TX21": ((with_claims(iat=NOW + 16, exp=NOW + 316),), "issued_in_future"),
    "TX22": ((with_claims(exp=NOW - 60 + 900),), "accepted"),
    "TX23": ((with_claims(exp=NOW - 60 + 901),), "lifetime"),
    "TX24": ((with_claims(exp=NOW, iat=NOW),), "lifetime"),
    "TX25": ((with_claims(exp="1800000240"),), "missing_claim"),
    "TX26": ((with_claims(aud=["x", "payables-api"]),), "accepted"),
    "TX27": ((lambda: token().replace(".", ""),), "malformed"),
    "TX28": (
        (with_claims(exp=True), body_text("1800000240", "1800000240.0")),
        "missing_claim",
    ),
    "TX29": ((with_header(kid=DROP), with_header(kid=7)), "unknown_key"),
    "TX30": ((lambda: token(body=[1]),), "malformed"),
    "TX31": ((token,), "accepted"),
    "TX32": ((with_claims(amr="otp"),), "missing_claim"),
}
FORGED = [f"TX{n:02d}" for n in range(1, 17)]


def test_t1_12_table_is_complete() -> None:
    assert list(TX) == [f"TX{n:02d}" for n in range(1, 33)]


@pytest.mark.parametrize("row", FORGED)
def test_t1_12_forged(row: str) -> None:
    makers, expected = TX[row]
    for make in makers:
        assert reason(make()) == expected


@pytest.mark.parametrize("row", ["TX12", "TX13", "TX14"])
def test_t1_12_no_fetch_beyond_the_one_allowed(row: str) -> None:
    fetch = Fetch()
    keys = KeyStore(fetch)
    assert isinstance(result(token(), keys=keys), Verified)
    assert fetch.count == 1
    for _ in range(20):
        assert isinstance(result(TX[row][0][0](), keys=keys), Rejected)
    assert fetch.count == 1


@pytest.mark.parametrize("row", [row for row in TX if row not in FORGED])
def test_t1_13_examples(row: str) -> None:
    makers, expected = TX[row]
    for make in makers:
        assert reason(make()) == expected


def test_t1_13_what_is_returned() -> None:
    assert result(token()) == Verified(
        sub="u-t1-clerk",
        jti="jti-0001",
        client="payables-web",
        iat=NOW - 60,
        exp=NOW + 240,
        mfa=False,
    )


@pytest.mark.parametrize(
    ("amr", "mfa"),
    [(DROP, False), ([], False), (["pwd"], False), (["otp"], True), (["pwd", "otp"], True)],
)
def test_t1_13_second_factor(amr: Any, mfa: bool) -> None:
    found = result(token(body=claims(amr=amr)))
    assert isinstance(found, Verified)
    assert found.mfa is mfa


# Each row follows from the words of SPEC 6.1 and 6.3.
MORE: dict[str, tuple[Callable[[], str], str]] = {
    "other client": (with_claims(azp="payables-cli"), "accepted"),
    "exactly 8,192 bytes": (lambda: of_length(8192), "accepted"),
    "bytes and not characters": (lambda: "é" * 4097, "too_large"),
    "empty": (lambda: "", "malformed"),
    "two parts": (lambda: token().rsplit(".", 1)[0], "malformed"),
    "four parts": (lambda: token() + ".x", "malformed"),
    "padded": (lambda: token() + "==", "malformed"),
    "line end": (lambda: token() + "\n", "malformed"),
    "space in front": (lambda: " " + token(), "malformed"),
    "plain base64": (lambda: token().rsplit(".", 1)[0] + ".++//", "malformed"),
    "not ASCII": (lambda: "é." + token().split(".", 1)[1], "malformed"),
    "header not JSON": (lambda: raw(b"{", json.dumps(claims()).encode()), "malformed"),
    "header not an object": (lambda: raw(b"[]", json.dumps(claims()).encode()), "malformed"),
    "header not UTF-8": (lambda: raw(b"\xff\xfe", json.dumps(claims()).encode()), "malformed"),
    "header of many brackets": (lambda: raw(b"[" * 5000, b"{}"), "malformed"),
    "payload not JSON": (lambda: raw(json.dumps(header()).encode(), b"{"), "malformed"),
    "payload not UTF-8": (lambda: raw(json.dumps(header()).encode(), b"\xff"), "malformed"),
    "payload of many brackets": (
        lambda: raw(json.dumps(header()).encode(), b"[" * 5000),
        "malformed",
    ),
    "payload a text": (lambda: token(body="x"), "malformed"),
    "payload not JSON, signed by another": (
        lambda: raw(json.dumps(header()).encode(), b"{", ATTACKER),
        "signature",
    ),
    "payload of many brackets, signed by another": (
        lambda: raw(json.dumps(header()).encode(), b"[" * 5000, ATTACKER),
        "signature",
    ),
    "signature empty": (lambda: token().rsplit(".", 1)[0] + ".", "signature"),
    "signature short": (lambda: token().rsplit(".", 1)[0] + "." + b64(b"x" * 58), "signature"),
    "signature of zeros": (lambda: token().rsplit(".", 1)[0] + "." + b64(bytes(64)), "signature"),
    "alg absent": (with_header(alg=DROP), "alg"),
    "alg in small letters": (with_header(alg="es256"), "alg"),
    "alg a list": (with_header(alg=["ES256"]), "alg"),
    "alg ES384": (with_header(alg="ES384"), "alg"),
    "crit empty": (with_header(crit=[]), "crit"),
    "crit null": (with_header(crit=None), "crit"),
    "typ absent": (with_header(typ=DROP), "typ"),
    "typ long form": (with_header(typ="application/at+jwt"), "typ"),
    "typ in capitals": (with_header(typ="AT+JWT"), "typ"),
    "kid empty": (with_header(kid=""), "unknown_key"),
    "kid a list": (with_header(kid=["k1"]), "unknown_key"),
    "kid an object": (with_header(kid={}), "unknown_key"),
    "jku and a good signature": (with_header(jku="http://192.0.2.1/"), "accepted"),
    "jwk and a good signature": (with_header(jwk=jwk(ATTACKER, "k1")), "accepted"),
    "x5u and a good signature": (with_header(x5u="http://192.0.2.1/"), "accepted"),
    "x5c and a good signature": (with_header(x5c=["AA=="]), "accepted"),
    "sub empty": (with_claims(sub=""), "missing_claim"),
    "sub a number": (with_claims(sub=7), "missing_claim"),
    "sub null": (with_claims(sub=None), "missing_claim"),
    "jti absent": (with_claims(jti=DROP), "missing_claim"),
    "jti empty": (with_claims(jti=""), "missing_claim"),
    "iss absent": (with_claims(iss=DROP), "missing_claim"),
    "iss a list": (with_claims(iss=[ISSUER]), "missing_claim"),
    "aud absent": (with_claims(aud=DROP), "missing_claim"),
    "aud a number": (with_claims(aud=7), "missing_claim"),
    "azp absent": (with_claims(azp=DROP), "missing_claim"),
    "azp a list": (with_claims(azp=["payables-web"]), "missing_claim"),
    "iat absent": (with_claims(iat=DROP), "missing_claim"),
    "iat true": (with_claims(iat=True), "missing_claim"),
    "iat as 1e9": (body_text("1799999940", "1e9"), "missing_claim"),
    "exp null": (with_claims(exp=None), "missing_claim"),
    "nbf a text": (with_claims(nbf="1800000000"), "missing_claim"),
    "nbf true": (with_claims(nbf=True), "missing_claim"),
    "nbf with a fraction": (with_claims(nbf=1799999000.5), "missing_claim"),
    "amr with a number": (with_claims(amr=["otp", 7]), "missing_claim"),
    "amr an object": (with_claims(amr={"otp": 1}), "missing_claim"),
    "audience is a part": (with_claims(aud="payables-api-2"), "audience"),
    "audience in capitals": (with_claims(aud="Payables-API"), "audience"),
    "audience list without it": (with_claims(aud=["x", "reports-api"]), "audience"),
    "audience list empty": (with_claims(aud=[]), "audience"),
    "issuer without the slash": (with_claims(iss="http://idp:8081"), "issuer"),
    "exp before iat": (with_claims(iat=NOW, exp=NOW - 1), "lifetime"),
    "a life of one second": (with_claims(iat=NOW, exp=NOW + 1), "accepted"),
    "an end far away": (with_claims(exp=10**300), "lifetime"),
}


@pytest.mark.parametrize("row", MORE)
def test_t1_13_words_of_the_rules(row: str) -> None:
    make, expected = MORE[row]
    assert reason(make()) == expected


def test_t1_13_signature_in_another_encoding() -> None:
    signed = token().rsplit(".", 1)[0]
    der = KEY.sign(signed.encode(), ec.ECDSA(hashes.SHA256()))
    assert reason(f"{signed}.{b64(der)}") == "signature"


def test_t1_13_a_number_too_long_to_read() -> None:
    text = json.dumps(claims()).replace("1800000240", "1" * 5000).encode()
    assert reason(raw(json.dumps(header()).encode(), text)) != "accepted"


# Any two rejections that can both hold: the earlier one is the answer. The header's `kid` decides
# `unknown_key`, so a wrong signature and an unknown key are combined by signing with another key.
Fault = Callable[[dict[str, Any], dict[str, Any]], None]
FAULTS: dict[str, Fault] = {
    "too_large": lambda head, _: head.update(x="x" * 9000),
    "malformed": lambda head, _: head.update(_part="!"),
    "alg": lambda head, _: head.update(alg="HS256"),
    "crit": lambda head, _: head.update(crit=["exp"]),
    "typ": lambda head, _: head.update(typ="JWT"),
    "unknown_key": lambda head, _: head.update(kid="zz"),
    "signature": lambda head, _: head.update(_key="attacker"),
    "missing_claim": lambda _, body: body.pop("jti"),
    "issuer": lambda _, body: body.update(iss="http://other:8081/"),
    "audience": lambda _, body: body.update(aud="reports-api"),
    "client": lambda _, body: body.update(azp="reports-web"),
    "expired": lambda _, body: body.update(exp=NOW - 15),
    "not_yet_valid": lambda _, body: body.update(nbf=NOW + 16),
    "issued_in_future": lambda _, body: body.update(iat=NOW + 16, exp=NOW + 316),
    "lifetime": lambda _, body: body.update(exp=body["iat"] + 901),
}
# expired sets the end, issued_in_future and lifetime set it too: they are combined by hand below.
BY_HAND = {
    ("expired", "issued_in_future"): {"iat": NOW + 16, "exp": NOW - 15},
    ("expired", "lifetime"): {"iat": NOW - 1000, "exp": NOW - 15},
    ("issued_in_future", "lifetime"): {"iat": NOW + 16, "exp": NOW + 16 + 901},
}


def build(names: tuple[str, str]) -> str:
    head, body = header(), claims()
    if names in BY_HAND:
        body.update(BY_HAND[names])
    else:
        for name in names:
            FAULTS[name](head, body)
    part, signer = head.pop("_part", None), head.pop("_key", None)
    made = token(head, body, ATTACKER if signer else KEY)
    return made.rsplit(".", 1)[0] + "." + part if part else made


def test_t1_13_faults_cover_every_reason() -> None:
    assert tuple(FAULTS) == REASONS


@pytest.mark.parametrize("names", list(itertools.combinations(REASONS, 2)))
def test_t1_13_the_earlier_reason_wins(names: tuple[str, str]) -> None:
    assert reason(build(names)) == names[0]


# Never an exception ---------------------------------------------------------------------------


@settings(max_examples=2000)
@given(st.binary(max_size=200))
def test_t1_13_random_bytes(data: bytes) -> None:
    found = result(data.decode("latin-1"))
    assert isinstance(found, Rejected)
    assert found.reason in REASONS


GOOD = token()


@settings(max_examples=2000)
@given(st.integers(0, len(GOOD) - 1), st.characters())
def test_t1_13_one_character_changed(place: int, character: str) -> None:
    text = GOOD[:place] + character + GOOD[place + 1 :]
    found = result(text)
    if isinstance(found, Verified):
        # Only the unused bits of the last character of a part can differ.
        parts = zip(text.split("."), GOOD.split("."), strict=True)
        assert all(_bytes(one) == _bytes(two) for one, two in parts)
    else:
        assert found.reason in REASONS


def _bytes(part: str) -> bytes:
    return base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))


json_values = st.recursive(
    st.one_of(st.none(), st.booleans(), st.integers(), st.text(max_size=5), st.floats()),
    lambda inner: st.one_of(
        st.lists(inner, max_size=3), st.dictionaries(st.text(max_size=5), inner, max_size=3)
    ),
    max_leaves=5,
)


@settings(max_examples=1000)
@given(
    st.sampled_from(["iss", "aud", "azp", "sub", "jti", "iat", "exp", "nbf", "amr"]), json_values
)
def test_t1_13_any_value_in_any_claim(name: str, value: Any) -> None:
    found = result(token(body=claims(**{name: value})))
    if isinstance(found, Rejected):
        assert found.reason in REASONS
    else:
        assert value is not None or name in ("nbf", "amr")


@settings(max_examples=1000)
@given(st.sampled_from(["alg", "typ", "kid", "crit", "jwk", "jku", "x5c"]), json_values)
def test_t1_13_any_value_in_any_header(name: str, value: Any) -> None:
    found = result(token(head=header(**{name: value})))
    if isinstance(found, Rejected):
        assert found.reason in REASONS
    else:
        assert name in ("jwk", "jku", "x5c") or value == header()[name]


def test_t1_13_a_key_source_that_raises_is_a_refusal() -> None:
    class Broken:
        def get(self, kid: str, now: int) -> Any:
            raise OSError("no issuer")

    found = verify(token(), NOW, Broken(), POLICY)
    assert isinstance(found, Rejected)


# T1.15 ------------------------------------------------------------------------------------------


def test_t1_15_rotation_without_restart() -> None:
    fresh = ec.generate_private_key(ec.SECP256R1())
    fetch = Fetch()
    keys = KeyStore(fetch)
    old = token()
    assert isinstance(result(old, NOW, keys), Verified)
    fetch.keys.append(jwk(fresh, "k2", use="sig", alg="ES256"))
    new = token(header(kid="k2"), claims(iat=NOW + 60, exp=NOW + 360), fresh)
    assert isinstance(result(new, NOW + 60, keys), Verified)
    assert fetch.count == 2, "one refresh"
    assert isinstance(result(old, NOW + 254, keys), Verified), "until it ends, with the leeway"
    found = result(old, NOW + 255, keys)
    assert isinstance(found, Rejected)
    assert found.reason == "expired"
    assert fetch.count == 2


def test_t1_15_a_withdrawn_key_ends_with_the_next_refresh() -> None:
    fetch = Fetch()
    keys = KeyStore(fetch)
    assert isinstance(result(token(), NOW, keys), Verified)
    fetch.keys = [jwk(ATTACKER, "k2", use="sig", alg="ES256")]
    late = token(body=claims(iat=NOW + 600, exp=NOW + 900))
    found = result(late, NOW + 600, keys)
    assert isinstance(found, Rejected)
    assert found.reason == "unknown_key"


def test_the_helper_signs_like_the_library() -> None:
    import jwt

    made = token()
    assert jwt.decode(made, KEY.public_key(), algorithms=["ES256"], audience=AUDIENCE, options={
        "verify_exp": False, "verify_iat": False,
    })["jti"] == "jti-0001"  # fmt: skip
    assert len(_bytes(sign("x"))) == 64
