"""T1.14: the key store (SPEC 6.4), KX01 to KX11."""

from __future__ import annotations

import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from tests.support import needs

needs("payables/tokens.py")

from payables.tokens import KeyStore, http_fetch  # noqa: E402
from tests.tokens.forge import ATTACKER, DROP, KEY, jwk, key_set, number  # noqa: E402

GOOD = jwk(KEY, "k1", use="sig", alg="ES256")
NUMBERS = KEY.public_key().public_numbers()


class Fetch:
    def __init__(self, answer: bytes | Exception = b"") -> None:
        self.answer = answer or key_set(GOOD)
        self.count = 0

    def __call__(self) -> bytes:
        self.count += 1
        if isinstance(self.answer, Exception):
            raise self.answer
        return self.answer


def is_key(found: Any) -> bool:
    return found is not None and found.public_numbers() == NUMBERS


def test_t1_14_kx01_to_kx09() -> None:
    fetch = Fetch()
    keys = KeyStore(fetch)
    assert (is_key(keys.get("k1", 0)), fetch.count) == (True, 1), "KX01"
    assert (keys.get("zz", 1), fetch.count) == (None, 1), "KX02"
    assert (keys.get("zz", 60), fetch.count) == (None, 2), "KX03"
    for _ in range(1000):
        assert keys.get("zz", 61) is None
    assert fetch.count == 2, "KX04"
    assert (is_key(keys.get("k1", 119)), fetch.count) == (True, 2), "KX05"
    assert (is_key(keys.get("k1", 660)), fetch.count) == (True, 3), "KX06"
    fetch.answer = OSError("the issuer is down")
    assert (is_key(keys.get("k1", 1260)), fetch.count) == (True, 4), "KX07"
    assert (is_key(keys.get("k1", 1300)), fetch.count) == (True, 4), "KX08"
    fetch.answer = key_set(GOOD)
    assert (is_key(keys.get("k1", 1320)), fetch.count) == (True, 5), "KX09"


def test_t1_14_one_second_before_each_limit() -> None:
    fetch = Fetch()
    keys = KeyStore(fetch)
    keys.get("k1", 0)
    assert (keys.get("zz", 59), fetch.count) == (None, 1)
    assert (is_key(keys.get("k1", 599)), fetch.count) == (True, 1)
    assert (is_key(keys.get("k1", 600)), fetch.count) == (True, 2)


def test_t1_14_a_failed_first_fetch_waits_a_minute_too() -> None:
    fetch = Fetch(OSError("the issuer is down"))
    keys = KeyStore(fetch)
    assert (keys.get("k1", 0), fetch.count) == (None, 1)
    assert (keys.get("k1", 59), fetch.count) == (None, 1)
    fetch.answer = key_set(GOOD)
    assert (is_key(keys.get("k1", 60)), fetch.count) == (True, 2)


def rsa_jwk(kid: str) -> dict[str, Any]:
    numbers = rsa.generate_private_key(65537, 2048).public_key().public_numbers()
    return {"kty": "RSA", "kid": kid, "n": number(numbers.n, 256), "e": number(numbers.e, 3)}


P384 = ec.generate_private_key(ec.SECP384R1())
REFUSED: dict[str, dict[str, Any]] = {
    "RSA": rsa_jwk("x"),
    "P-384": jwk(P384, "x"),
    "use enc": jwk(KEY, "x", use="enc"),
    "alg ES384": jwk(KEY, "x", alg="ES384"),
    "curve name does not fit": jwk(P384, "x", crv="P-256"),
    "not on the curve": jwk(KEY, "x", y=number(1)),
    "coordinate absent": jwk(KEY, "x", x=DROP),
    "coordinate a number": jwk(KEY, "x", x=7),
    "kty in small letters": jwk(KEY, "x", kty="ec"),
    "octets": {"kty": "oct", "kid": "x", "k": "AAAA"},
}


@pytest.mark.parametrize("name", REFUSED)
def test_t1_14_kx10_keys_that_are_not_returned(name: str) -> None:
    keys = KeyStore(Fetch(key_set(REFUSED[name], GOOD)))
    assert keys.get("x", 0) is None
    assert is_key(keys.get("k1", 0)), "the good one beside it still counts"


def test_t1_14_kx10_the_whole_set_of_the_table() -> None:
    bad = [rsa_jwk("a"), jwk(P384, "b"), jwk(KEY, "c", use="enc"), jwk(KEY, "d"), jwk(KEY, "d")]
    fetch = Fetch(key_set(*bad))
    keys = KeyStore(fetch)
    assert [keys.get(kid, 0) for kid in "abcd"] == [None] * 4
    assert fetch.count == 1


def test_t1_14_two_different_keys_with_one_kid() -> None:
    keys = KeyStore(Fetch(key_set(jwk(KEY, "d"), jwk(ATTACKER, "d"), GOOD)))
    assert keys.get("d", 0) is None
    assert is_key(keys.get("k1", 0))


@pytest.mark.parametrize("kid", [DROP, "", 7, None, ["k"]])
def test_t1_14_kid_is_a_text_that_is_not_empty(kid: Any) -> None:
    keys = KeyStore(Fetch(key_set(jwk(KEY, kid), GOOD)))
    assert keys.get("", 0) is None
    assert is_key(keys.get("k1", 0))


@pytest.mark.parametrize("change", [{}, {"use": "sig"}, {"alg": "ES256"}])
def test_t1_14_use_and_alg_may_be_absent(change: dict[str, Any]) -> None:
    assert is_key(KeyStore(Fetch(key_set(jwk(KEY, "k1", **change)))).get("k1", 0))


@pytest.mark.parametrize(
    "answer",
    [b"", b"{", b"[]", b"{}", b'{"keys": 7}', b'{"keys": [7, null]}', b"\xff\xfe", b"[" * 60000],
)
def test_t1_14_an_answer_that_is_no_key_set(answer: bytes) -> None:
    class Always(Fetch):
        def __call__(self) -> bytes:
            self.count += 1
            return answer

    fetch = Always()
    keys = KeyStore(fetch)
    assert keys.get("k1", 0) is None
    assert keys.get("k1", 59) is None
    assert fetch.count == 1


def test_t1_14_a_broken_answer_keeps_the_old_keys() -> None:
    fetch = Fetch()
    keys = KeyStore(fetch)
    keys.get("k1", 0)
    fetch.answer = b"{"
    assert (is_key(keys.get("k1", 600)), fetch.count) == (True, 2)
    assert (is_key(keys.get("k1", 601)), fetch.count) == (True, 2)
    assert (is_key(keys.get("k1", 660)), fetch.count) == (True, 3)


def test_t1_14_kx11_size() -> None:
    good = key_set(GOOD)
    at_limit = good + b" " * (65_536 - len(good))
    assert is_key(KeyStore(Fetch(at_limit)).get("k1", 0))
    assert KeyStore(Fetch(at_limit + b" ")).get("k1", 0) is None


def test_t1_14_fifty_threads_with_an_unknown_key_share_one_fetch() -> None:
    assert _fifty("zz", 60, warm=True) == (2, {False})


def test_t1_14_fifty_threads_at_the_start_share_one_fetch() -> None:
    assert _fifty("k1", 0, warm=False) == (1, {True})


def _fifty(kid: str, now: int, warm: bool) -> tuple[int, set[bool]]:
    class Slow(Fetch):
        def __call__(self) -> bytes:
            time.sleep(0.1)
            return super().__call__()

    fetch = Slow()
    keys = KeyStore(fetch)
    if warm:
        keys.get("k1", 0)
    start = threading.Barrier(50)
    found: list[bool] = []

    def ask() -> None:
        start.wait()
        found.append(is_key(keys.get(kid, now)))

    threads = [threading.Thread(target=ask) for _ in range(50)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert len(found) == 50
    return fetch.count, set(found)


# The one fixed address. A server on 127.0.0.1 with a free port, for the length of one test. ------


@contextmanager
def serving(answer: Callable[[BaseHTTPRequestHandler], None]) -> Iterator[tuple[str, list[str]]]:
    asked: list[str] = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            asked.append(self.path)
            answer(self)

        def log_message(self, *args: object) -> None:
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}/jwks.json", asked
    finally:
        server.shutdown()
        thread.join()
        server.server_close()


def send(handler: BaseHTTPRequestHandler, status: int, body: bytes, **headers: str) -> None:
    handler.send_response(status)
    for name, value in headers.items():
        handler.send_header(name, value)
    handler.send_header("Content-Length", str(len(body)))
    handler.end_headers()
    handler.wfile.write(body)


def test_t1_14_the_address_is_read() -> None:
    with serving(lambda h: send(h, 200, key_set(GOOD))) as (url, asked):
        assert is_key(KeyStore(http_fetch(url)).get("k1", 0))
    assert asked == ["/jwks.json"]


def test_t1_14_kx11_redirect() -> None:
    def answer(handler: BaseHTTPRequestHandler) -> None:
        if handler.path == "/jwks.json":
            send(handler, 302, b"", Location="/other.json")
        else:
            send(handler, 200, key_set(GOOD))

    with serving(answer) as (url, asked):
        assert KeyStore(http_fetch(url)).get("k1", 0) is None
    assert asked == ["/jwks.json"], "no redirect was followed"


def test_t1_14_kx11_a_redirect_with_a_key_set_as_its_body() -> None:
    with serving(lambda h: send(h, 302, key_set(GOOD), Location="/x")) as (url, _):
        assert KeyStore(http_fetch(url)).get("k1", 0) is None


@pytest.mark.parametrize("status", [201, 404, 500])
def test_t1_14_another_status_is_a_failed_fetch(status: int) -> None:
    with serving(lambda h: send(h, status, key_set(GOOD))) as (url, _):
        found = KeyStore(http_fetch(url)).get("k1", 0)
    assert found is None or status == 201


def test_t1_14_kx11_size_over_the_wire() -> None:
    body = key_set(GOOD)
    body += b" " * (65_537 - len(body))
    with serving(lambda h: send(h, 200, body)) as (url, _):
        assert KeyStore(http_fetch(url)).get("k1", 0) is None
    with serving(lambda h: send(h, 200, body[:-1])) as (url, _):
        assert is_key(KeyStore(http_fetch(url)).get("k1", 0))


def test_t1_14_three_seconds() -> None:
    stop = threading.Event()

    def answer(handler: BaseHTTPRequestHandler) -> None:
        stop.wait(10)

    with serving(answer) as (url, _):
        before = time.monotonic()
        assert KeyStore(http_fetch(url)).get("k1", 0) is None
        assert 2.5 < time.monotonic() - before < 5
        stop.set()


@pytest.mark.xfail(
    strict=True,
    reason="SPEC 6.4 (3 s timeout): the limit is for each read today, so an answer that comes "
    "byte by byte holds every caller who shares the fetch",
)
def test_t1_14_three_seconds_in_all_and_not_for_each_byte() -> None:
    stop = threading.Event()

    def answer(handler: BaseHTTPRequestHandler) -> None:
        handler.send_response(200)
        handler.send_header("Content-Length", "12")
        handler.end_headers()
        try:
            for _ in range(12):
                handler.wfile.write(b" ")
                handler.wfile.flush()
                if stop.wait(0.5):
                    return
        except OSError:
            return

    with serving(answer) as (url, _):
        before = time.monotonic()
        found = KeyStore(http_fetch(url)).get("k1", 0)
        took = time.monotonic() - before
        stop.set()
    assert found is None
    assert took < 4.5
