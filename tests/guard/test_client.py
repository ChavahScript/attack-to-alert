"""T0.06 to T0.08 and the limits of SPEC 3.5: the client around the guard.

Nothing leaves the process: every connection is one end of a socket pair whose other end is a small
server in a thread of the test.
"""

from __future__ import annotations

import json
import socket
import threading
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest

from tests.support import needs

needs("roe/guard.py", "roe/client.py")

from roe.client import Answer, Client, Refused, challenge_answer  # noqa: E402
from roe.guard import Scope  # noqa: E402

KEY = bytes(range(32))
NOW = 1806300000.0
LAB = "172.30.77.10"
URL = "http://api:8000/v1/invoices"


def lab_scope(**changes: object) -> Scope:
    values: dict[str, object] = {
        "owner": "owner of the lab",
        "signed_on": "2027-03-28",
        "window": (1806278400, 1806364800),
        "hosts": frozenset({"api", "idp"}),
        "ports": frozenset({8000, 8081}),
        "subnet": "172.30.77.0/24",
        "actions": frozenset({"S01", "HEALTH"}),
        "banned": frozenset({"FLOOD", "DOS", "SCAN"}),
        "max_requests": 2000,
        "max_per_second": 20,
    }
    return Scope(**{**values, **changes})  # type: ignore[arg-type]


class Server:
    """Answers the challenge with KEY and everything else with `answer`."""

    def __init__(self) -> None:
        self.connected: list[tuple[str, int, float]] = []
        self.requests: list[bytes] = []
        self.answer = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
        self.key = KEY
        self._threads: list[threading.Thread] = []

    def connect(self, address: str, port: int, timeout: float) -> socket.socket:
        self.connected.append((address, port, timeout))
        near, far = socket.socketpair()
        near.settimeout(timeout)
        thread = threading.Thread(target=self._serve, args=(far,))
        thread.start()
        self._threads.append(thread)
        return near

    def _serve(self, far: socket.socket) -> None:
        with far:
            data = b""
            while b"\r\n\r\n" not in data:
                more = far.recv(65536)
                if not more:
                    return
                data += more
            self.requests.append(data)
            target = data.split(b" ", 2)[1]
            if target.startswith(b"/lab/challenge?n="):
                text = challenge_answer(self.key, target.partition(b"n=")[2].decode()).encode()
                far.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%b" % (len(text), text))
            else:
                far.sendall(self.answer)

    def join(self) -> None:
        for thread in self._threads:
            thread.join(timeout=5)

    @property
    def challenges(self) -> list[bytes]:
        return [r for r in self.requests if b" /lab/challenge?n=" in r.split(b"\r\n")[0]]

    @property
    def real(self) -> list[bytes]:
        return [r for r in self.requests if r not in self.challenges]


@pytest.fixture
def server() -> Iterator[Server]:
    running = Server()
    yield running
    running.join()


class Clock:
    def __init__(self) -> None:
        self.now = NOW

    def __call__(self) -> float:
        return self.now


def client(
    server: Server,
    run_dir: Path,
    *,
    scope: Scope | None = None,
    resolve: Callable[[str], list[str]] | None = None,
    clock: Callable[[], float] | None = None,
    env: frozenset[str] = frozenset({"PATH"}),
    run: str = "run-1",
) -> Client:
    return Client(
        scope if scope is not None else lab_scope(),
        run,
        KEY,
        run_dir=run_dir,
        clock=clock or Clock(),
        resolve=resolve or (lambda _: [LAB]),
        connect=server.connect,
        env_names=lambda: env,
    )


def verdicts(run_dir: Path) -> list[dict[str, object]]:
    path = run_dir / "roe.jsonl"
    return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []


def reason_of(asking: Client) -> str:
    try:
        asking.send("GET", URL, "S01")
    except Refused as refused:
        return refused.verdict.reason
    return "allowed"


def test_t0_06_one_lookup_and_the_verified_address(server: Server, tmp_path: Path) -> None:
    given: list[list[str]] = []

    def resolve(_: str) -> list[str]:
        given.append([LAB] if not given else ["203.0.113.9"])
        return given[-1]

    answer = client(server, tmp_path, resolve=resolve).send("GET", URL, "S01")
    assert answer.status == 200
    assert given == [[LAB]]
    assert {(a, p) for a, p, _ in server.connected} == {(LAB, 8000)}
    # The system resolver is not asked either: the connection is made to an address.
    assert all(b"\r\nhost: api:8000\r\n" in r.lower() for r in server.requests)
    assert all(t == 5 for _, _, t in server.connected), "5 s timeout"


def test_t0_06_the_next_attempt_is_looked_up_again_and_refused(
    server: Server, tmp_path: Path
) -> None:
    answers = iter([[LAB], ["203.0.113.9"]])
    asking = client(server, tmp_path, resolve=lambda _: next(answers))
    asking.send("GET", URL, "S01")
    sent = len(server.connected)
    with pytest.raises(Refused) as refused:
        asking.send("GET", URL, "S01")
    assert refused.value.verdict.reason == "address_not_allowed"
    assert len(server.connected) == sent


def test_t0_07_redirect_is_not_followed(server: Server, tmp_path: Path) -> None:
    server.answer = (
        b"HTTP/1.1 302 Found\r\nLocation: http://api:8000/elsewhere\r\nContent-Length: 0\r\n\r\n"
    )
    answer = client(server, tmp_path).send("GET", URL, "S01")
    server.join()
    assert isinstance(answer, Answer)
    assert answer.status == 302
    assert len(server.real) == 1
    assert len(server.connected) == 2, "the challenge and the one request"


def test_t0_07_proxies_set_after_the_verdict_are_not_used(
    server: Server, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def resolve(_: str) -> list[str]:
        for name in ("HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"):
            monkeypatch.setenv(name, "http://192.0.2.1:3128")
        return [LAB]

    answer = client(server, tmp_path, resolve=resolve).send("GET", URL, "S01")
    server.join()
    assert answer.status == 200
    assert {a for a, _, _ in server.connected} == {LAB}
    assert server.real[0].startswith(b"GET /v1/invoices HTTP/1.1\r\n"), "no proxy form"


@pytest.mark.parametrize(
    ("url", "action", "reason"),
    [
        ("http://example.com:8000/", "S01", "host_not_listed"),
        (URL, "FLOOD", "action_banned"),
        ("https://api:8000/", "S01", "bad_url"),
    ],
)
def test_t0_07_a_refused_attempt_sends_nothing(
    server: Server, tmp_path: Path, url: str, action: str, reason: str
) -> None:
    with pytest.raises(Refused) as refused:
        client(server, tmp_path).send("GET", url, action)
    assert refused.value.verdict.reason == reason
    assert server.connected == []


def test_t0_07_a_proxy_in_the_environment_refuses(server: Server, tmp_path: Path) -> None:
    with pytest.raises(Refused) as refused:
        client(server, tmp_path, env=frozenset({"HTTP_PROXY"})).send("GET", URL, "S01")
    assert refused.value.verdict.reason == "proxy_set"
    assert server.connected == []


def test_t0_07_a_wrong_challenge_answer_stops_the_request(server: Server, tmp_path: Path) -> None:
    server.key = bytes(32)
    with pytest.raises(Refused) as refused:
        client(server, tmp_path).send("GET", URL, "S01")
    server.join()
    assert refused.value.verdict.reason == "challenge_failed"
    assert (len(server.challenges), len(server.real)) == (1, 0)


def test_challenge_is_drawn_for_each_connection(server: Server, tmp_path: Path) -> None:
    asking = client(server, tmp_path)
    for _ in range(5):
        asking.send("GET", URL, "S01")
    server.join()
    drawn = {r.split(b" ")[1] for r in server.challenges}
    assert len(drawn) == 5
    assert all(len(d.partition(b"n=")[2]) == 32 for d in drawn)


def test_t0_08_one_line_for_each_attempt(server: Server, tmp_path: Path) -> None:
    clock = Clock()
    asking = client(server, tmp_path, clock=clock)
    kinds = [(URL, "S01"), ("http://example.com:8000/", "S01"), (URL, "DOS"), ("not a url", "S01")]
    for number in range(100):
        clock.now += 1
        try:
            asking.send("GET", *kinds[number % 4])
        except Refused:
            assert number % 4 != 0
    lines = verdicts(tmp_path)
    assert len(lines) == 100
    reasons = [line["reason"] for line in lines]
    assert reasons == ["allowed", "host_not_listed", "action_banned", "bad_url"] * 25
    assert [line["allowed"] for line in lines] == [True, False, False, False] * 25


def test_the_challenge_counts_as_a_request(server: Server, tmp_path: Path) -> None:
    clock = Clock()
    asking = client(server, tmp_path, scope=lab_scope(max_requests=10), clock=clock)
    reasons = set()
    for _ in range(8):
        clock.now += 2
        reasons.add(reason_of(asking))
    assert reasons == {"allowed", "run_budget"}
    assert len(server.connected) <= 10
    assert len(server.connected) >= 8, "the budget is usable"


def test_the_rate_holds_with_challenges(server: Server, tmp_path: Path) -> None:
    asking = client(server, tmp_path, scope=lab_scope(max_per_second=6))
    reasons = {reason_of(asking) for _ in range(20)}
    assert reasons == {"allowed", "rate"}
    assert len(server.connected) <= 6


def test_three_containers_share_one_count(server: Server, tmp_path: Path) -> None:
    clock = Clock()
    asking = [
        client(server, tmp_path, scope=lab_scope(max_requests=12), clock=clock) for _ in range(3)
    ]
    reasons = set()
    for number in range(30):
        clock.now += 2
        reasons.add(reason_of(asking[number % 3]))
    assert reasons == {"allowed", "run_budget"}
    assert len(server.connected) <= 12


def test_another_run_has_a_count_of_its_own(server: Server, tmp_path: Path) -> None:
    clock = Clock()
    for run in ("run-1", "run-2"):
        one = client(server, tmp_path, scope=lab_scope(max_requests=2), clock=clock, run=run)
        clock.now += 2
        assert one.send("GET", URL, "S01").status == 200


def test_the_kill_file_stops_the_client(server: Server, tmp_path: Path) -> None:
    asking = client(server, tmp_path)
    (tmp_path / "STOP").touch()
    with pytest.raises(Refused) as refused:
        asking.send("GET", URL, "S01")
    assert refused.value.verdict.reason == "stopped"
    assert server.connected == []


def test_a_step_that_is_not_http_gets_a_verdict_and_sends_only_the_challenge(
    server: Server, tmp_path: Path
) -> None:
    verdict = client(server, tmp_path).ask("http://api:8000/", "HEALTH")
    server.join()
    assert (verdict.allowed, verdict.address) == (True, LAB)
    assert (len(server.challenges), len(server.real)) == (1, 0)


def test_no_scope_is_refused_and_logged(server: Server, tmp_path: Path) -> None:
    asking = Client(None, "run-1", KEY, run_dir=tmp_path, clock=Clock(), connect=server.connect)
    with pytest.raises(Refused) as refused:
        asking.send("GET", URL, "S01")
    assert refused.value.verdict.reason == "no_scope"
    assert [line["reason"] for line in verdicts(tmp_path)] == ["no_scope"]
    assert server.connected == []


def test_t0_15_vector_of_the_client() -> None:
    assert (
        challenge_answer(KEY, "00112233445566778899aabbccddeeff")
        == "d1f2611c286e779c19bbd473ad0e0159f3dccca2a8636e3b6007c4d124fecb04"
    )
