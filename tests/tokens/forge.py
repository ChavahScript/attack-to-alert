"""Tokens and key sets made by hand, so that every byte of a forged one can be chosen."""

from __future__ import annotations

import base64
import json
from typing import Any

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

NOW = 1800000000
ISSUER, AUDIENCE = "http://idp:8081/", "payables-api"
CLIENTS = frozenset({"payables-web", "payables-cli"})
DROP = object()

KEY = ec.generate_private_key(ec.SECP256R1())
ATTACKER = ec.generate_private_key(ec.SECP256R1())


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def number(value: int, size: int = 32) -> str:
    return b64(value.to_bytes(size, "big"))


def jwk(key: ec.EllipticCurvePrivateKey, kid: Any, **more: Any) -> dict[str, Any]:
    numbers = key.public_key().public_numbers()
    size = (key.curve.key_size + 7) // 8
    curve = {256: "P-256", 384: "P-384"}[key.curve.key_size]
    entry = {
        "kty": "EC",
        "crv": curve,
        "x": number(numbers.x, size),
        "y": number(numbers.y, size),
        "kid": kid,
    }
    return {k: v for k, v in {**entry, **more}.items() if v is not DROP}


def key_set(*keys: dict[str, Any]) -> bytes:
    return json.dumps({"keys": list(keys)}).encode()


def header(**changes: Any) -> dict[str, Any]:
    base = {"alg": "ES256", "typ": "at+jwt", "kid": "k1"}
    return {k: v for k, v in {**base, **changes}.items() if v is not DROP}


def claims(**changes: Any) -> dict[str, Any]:
    base = {
        "iss": ISSUER,
        "aud": AUDIENCE,
        "azp": "payables-web",
        "sub": "u-t1-clerk",
        "jti": "jti-0001",
        "iat": NOW - 60,
        "exp": NOW + 240,
    }
    return {k: v for k, v in {**base, **changes}.items() if v is not DROP}


def sign(signed: str, key: ec.EllipticCurvePrivateKey = KEY) -> str:
    der = key.sign(signed.encode("ascii"), ec.ECDSA(hashes.SHA256()))
    r, s = decode_dss_signature(der)
    size = (key.curve.key_size + 7) // 8
    return b64(r.to_bytes(size, "big") + s.to_bytes(size, "big"))


def raw(head: bytes, body: bytes, key: ec.EllipticCurvePrivateKey = KEY) -> str:
    signed = f"{b64(head)}.{b64(body)}"
    return f"{signed}.{sign(signed, key)}"


def token(
    head: dict[str, Any] | None = None,
    body: Any = None,
    key: ec.EllipticCurvePrivateKey = KEY,
) -> str:
    chosen_head = header() if head is None else head
    chosen_body = claims() if body is None else body
    return raw(json.dumps(chosen_head).encode(), json.dumps(chosen_body).encode(), key)


def of_length(size: int, key: ec.EllipticCurvePrivateKey = KEY) -> str:
    """A valid token of exactly `size` bytes."""
    for tail in range(4):
        low = token(header(x=""), claims(jti="j" * (1 + tail)), key)
        pad = (size - len(low)) * 3 // 4 - 8
        for extra in range(pad, pad + 24):
            made = token(header(x="x" * extra), claims(jti="j" * (1 + tail)), key)
            if len(made) == size:
                return made
    raise AssertionError(f"no token of {size} bytes")
