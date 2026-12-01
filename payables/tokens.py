# Token verifier and key store (SPEC 6). A token proves who is calling and nothing else.
# verify() reads no clock and never raises. PyJWT checks the signature; the rest is done here.
import base64
import json
import re
from collections.abc import Callable
from contextlib import suppress
from dataclasses import dataclass
from http.client import HTTPConnection
from socket import SHUT_RDWR, socket
from threading import Lock, Timer
from time import monotonic
from typing import Any, Protocol
from urllib.parse import urlsplit

from cryptography.hazmat.primitives.asymmetric.ec import (
    SECP256R1,
    EllipticCurvePublicKey,
    EllipticCurvePublicNumbers,
)
from jwt.algorithms import ECAlgorithm

type PublicKey = EllipticCurvePublicKey

ES256 = ECAlgorithm(ECAlgorithm.SHA256, SECP256R1)
BASE64URL = re.compile(r"[A-Za-z0-9_-]*")
MAX_SET, FETCH_TIMEOUT, FETCH_GAP, MAX_AGE = 65_536, 3.0, 60, 600


@dataclass(frozen=True)
class Policy:
    issuer: str
    audience: str
    clients: frozenset[str]
    leeway: int = 15
    max_life: int = 900
    max_bytes: int = 8192


@dataclass(frozen=True)
class Verified:
    sub: str
    jti: str
    client: str
    iat: int
    exp: int
    mfa: bool


@dataclass(frozen=True)
class Rejected:
    reason: str


class KeySource(Protocol):
    def get(self, kid: str, now: int) -> PublicKey | None: ...


def verify(token: str, now: int, keys: KeySource, policy: Policy) -> Verified | Rejected:
    try:
        return _verify(token, now, keys, policy)
    except Exception:  # what cannot be taken apart or read
        return Rejected("malformed")


def _verify(token: str, now: int, keys: KeySource, policy: Policy) -> Verified | Rejected:
    if len(token.encode("utf-8", "surrogatepass")) > policy.max_bytes:
        return Rejected("too_large")
    head, body, mac = token.split(".")
    header, payload, signature = _object(_decode(head)), _decode(body), _decode(mac)
    if header.get("alg") != "ES256":
        return Rejected("alg")
    if "crit" in header:
        return Rejected("crit")
    if header.get("typ") != "at+jwt":
        return Rejected("typ")
    if (key := _key(keys, header.get("kid"), now)) is None:
        return Rejected("unknown_key")
    if not ES256.verify(f"{head}.{body}".encode("ascii"), key, signature):
        return Rejected("signature")
    claims = _object(payload)  # not before this line
    if not _complete(claims):
        return Rejected("missing_claim")
    iat, exp, late, early = claims["iat"], claims["exp"], now - policy.leeway, now + policy.leeway
    audience = [claims["aud"]] if isinstance(claims["aud"], str) else claims["aud"]
    for reason, holds in (
        ("issuer", claims["iss"] == policy.issuer),
        ("audience", policy.audience in audience),
        ("client", claims["azp"] in policy.clients),
        ("expired", exp > late),
        ("not_yet_valid", claims.get("nbf", early) <= early),
        ("issued_in_future", iat <= early),
        ("lifetime", 0 < exp - iat <= policy.max_life),
    ):
        if not holds:
            return Rejected(reason)
    mfa = "otp" in claims.get("amr", [])
    return Verified(claims["sub"], claims["jti"], claims["azp"], iat, exp, mfa)


def _key(keys: KeySource, kid: object, now: int) -> PublicKey | None:
    if type(kid) is not str or not kid:
        return None
    try:
        key: object = keys.get(kid, now)
    except Exception:
        return None
    if isinstance(key, EllipticCurvePublicKey) and isinstance(key.curve, SECP256R1):
        return key
    return None


def _complete(claims: dict[str, Any]) -> bool:
    # Exact types: true is not an integer here, and neither is 1.0.
    return (
        all(type(claims.get(name)) is str for name in ("iss", "azp", "sub", "jti"))
        and (claims["sub"] != "" and claims["jti"] != "")
        and (type(claims.get("aud")) is str or _texts(claims.get("aud")))
        and (type(claims.get("iat")) is int and type(claims.get("exp")) is int)
        and type(claims.get("nbf", 0)) is int
        and _texts(claims.get("amr", []))
    )


def _texts(value: object) -> bool:
    return type(value) is list and all(type(item) is str for item in value)


def _decode(part: str) -> bytes:
    raw = base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))
    # One spelling per value: the decoder above skips strange characters and spare bits.
    if not BASE64URL.fullmatch(part) or base64.urlsafe_b64encode(raw).rstrip(b"=") != part.encode():
        raise ValueError("not base64url without padding")
    return raw


def _object(raw: bytes) -> dict[str, Any]:
    value = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique, parse_constant=_refuse)
    if type(value) is not dict:
        raise ValueError("not a JSON object")
    return value


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    if len(dict(pairs)) != len(pairs):
        raise ValueError("a member is written twice")
    return dict(pairs)


def _refuse(name: str) -> None:
    raise ValueError(f"{name} is not JSON")


class KeyStore:
    """Public keys from one fixed address, fetched at most once a minute after the first time."""

    def __init__(self, fetch: Callable[[], bytes]) -> None:
        self._fetch = fetch
        self._lock = Lock()
        self._keys: dict[str, PublicKey] = {}
        self._tried: int | None = None
        self._good: int | None = None

    def get(self, kid: str, now: int) -> PublicKey | None:
        if not self._due(kid, now):
            return self._keys.get(kid)
        with self._lock:  # whoever waited here asks again and finds the attempt made
            if self._due(kid, now):
                self._refresh(now)
            return self._keys.get(kid)

    def _due(self, kid: str, now: int) -> bool:
        stale = self._good is None or now - self._good >= MAX_AGE
        waited = self._tried is None or now - self._tried >= FETCH_GAP
        return waited and (stale or kid not in self._keys)

    def _refresh(self, now: int) -> None:
        try:
            raw = self._fetch()
            if len(raw) > MAX_SET:
                raise ValueError("the key set is too long")
            self._keys, self._good = _read_set(raw), now
        except Exception:
            return  # the old keys stay
        finally:
            self._tried = now


def _read_set(raw: bytes) -> dict[str, PublicKey]:
    entries = [entry for entry in _object(raw)["keys"] if isinstance(entry, dict)]
    kids = [entry.get("kid") for entry in entries]
    found = {}
    for kid, entry in zip(kids, entries, strict=True):
        if type(kid) is str and kid and kids.count(kid) == 1 and (key := _public_key(entry)):
            found[kid] = key
    return found


def _public_key(entry: dict[str, Any]) -> PublicKey | None:
    wanted = {"kty": "EC", "crv": "P-256", "use": "sig", "alg": "ES256"}
    if any(entry.get(name, value) != value for name, value in wanted.items()):
        return None
    try:
        x, y = (int.from_bytes(_decode(entry[name])) for name in ("x", "y"))
        # A private part, if somebody publishes one, is not read. The point must be on the curve.
        return EllipticCurvePublicNumbers(x, y, SECP256R1()).public_key()
    except Exception:
        return None


def _hang_up(sock: socket) -> None:
    with suppress(OSError):
        sock.shutdown(SHUT_RDWR)


def http_fetch(url: str) -> Callable[[], bytes]:
    parts = urlsplit(url)
    if parts.scheme != "http" or not parts.hostname:
        raise ValueError("the key set has one fixed http:// address")
    host, port, path = parts.hostname, parts.port, parts.path

    def fetch() -> bytes:
        end = monotonic() + FETCH_TIMEOUT
        connection = HTTPConnection(host, port, timeout=FETCH_TIMEOUT)  # no redirect, no proxy
        connection.connect()
        # The time is for the whole answer: one that comes byte by byte is cut off as well.
        limit = Timer(max(0.0, end - monotonic()), _hang_up, (connection.sock,))
        limit.daemon = True
        limit.start()
        try:
            connection.request("GET", path or "/")
            response = connection.getresponse()
            if response.status != 200:
                raise ValueError(f"the key set was answered with {response.status}")
            content = response.read(MAX_SET + 1)
            if monotonic() >= end:
                raise TimeoutError("the key set took too long")
            return content
        finally:
            limit.cancel()
            connection.close()

    return fetch
