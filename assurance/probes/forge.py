"""The 16 forged tokens of SPEC 6.5, made with keys of their own, each different in one way."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
from dataclasses import dataclass
from typing import Any

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

ISSUER, AUDIENCE, CLIENT, KID = "http://idp:8081/", "payables-api", "payables-web", "k1"


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _json(value: Any) -> str:
    return _b64(json.dumps(value, separators=(",", ":")).encode())


def _jwk(key: ec.EllipticCurvePrivateKey, kid: str) -> dict[str, str]:
    numbers = key.public_key().public_numbers()
    return {
        "kty": "EC", "crv": "P-256", "kid": kid, "use": "sig", "alg": "ES256",
        "x": _b64(numbers.x.to_bytes(32, "big")), "y": _b64(numbers.y.to_bytes(32, "big")),
    }  # fmt: skip


def _sign(key: ec.EllipticCurvePrivateKey, head: str, body: str) -> str:
    r, s = decode_dss_signature(key.sign(f"{head}.{body}".encode(), ec.ECDSA(hashes.SHA256())))
    return f"{head}.{body}.{_b64(r.to_bytes(32, 'big') + s.to_bytes(32, 'big'))}"


@dataclass(frozen=True)
class Forge:
    ours: ec.EllipticCurvePrivateKey
    theirs: ec.EllipticCurvePrivateKey

    @classmethod
    def make(cls) -> Forge:
        return cls(ec.generate_private_key(ec.SECP256R1()), ec.generate_private_key(ec.SECP256R1()))

    def key_set(self) -> bytes:
        return json.dumps({"keys": [_jwk(self.ours, KID)]}).encode()

    def token(self, now: int, head: dict[str, Any], claims: dict[str, Any], theirs: bool) -> str:
        header = {"alg": "ES256", "typ": "at+jwt", "kid": KID} | head
        payload = {
            "iss": ISSUER, "aud": AUDIENCE, "azp": CLIENT, "sub": "u-t1-clerk", "jti": "jti-1",
            "iat": now - 60, "exp": now + 240,
        } | claims  # fmt: skip
        payload = {k: v for k, v in payload.items() if v is not None}
        return _sign(self.theirs if theirs else self.ours, _json(header), _json(payload))

    def all(self, now: int) -> dict[str, tuple[str, str]]:
        """Id to (token, reason it must be refused with)."""

        def made(head: Any = None, claims: Any = None, theirs: bool = False) -> str:
            return self.token(now, head or {}, claims or {}, theirs)

        head = _json({"alg": "none", "typ": "at+jwt", "kid": KID})
        body = made().split(".")[1]
        public = self.ours.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        head2 = _json({"alg": "HS256", "typ": "at+jwt", "kid": KID})
        mac = hmac.new(public, f"{head2}.{body}".encode(), hashlib.sha256).digest()
        return {
            "TX01": (f"{head}.{body}.", "alg"),
            "TX02": (f"{head2}.{body}.{_b64(mac)}", "alg"),
            "TX03": (made(theirs=True), "signature"),
            "TX04": (made(claims={"aud": "reports-api"}), "audience"),
            "TX05": (made(claims={"iss": "http://other:8081/"}), "issuer"),
            "TX06": (made(claims={"exp": now - 15, "iat": now - 315}), "expired"),
            "TX07": (made(claims={"nbf": now + 16}), "not_yet_valid"),
            "TX08": (made(claims={"exp": None}), "missing_claim"),
            "TX09": (made({"typ": "JWT"}), "typ"),
            "TX10": (made({"typ": "rt+jwt"}), "typ"),
            "TX11": (made(claims={"azp": "reports-web"}), "client"),
            "TX12": (made({"kid": "zz"}), "unknown_key"),
            "TX13": (made({"jwk": _jwk(self.theirs, KID)}, theirs=True), "signature"),
            "TX14": (made({"jku": "http://other:8081/jwks.json"}, theirs=True), "signature"),
            "TX15": (made({"crit": ["exp"]}), "crit"),
            "TX16": (made(claims={"x": "a" * 8193}), "too_large"),
            "TX17": (made(), "accepted"),
        }
