# The one way a scenario or benign traffic reaches the lab (SPEC 3.5): ask the guard, count, log,
# connect to the address of the verdict. No second name lookup, no redirect, no proxy.
import argparse
import fcntl
import hashlib
import hmac
import json
import os
import re
import secrets
import socket
import sys
import time
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass
from http.client import HTTPConnection, HTTPException
from pathlib import Path

from roe.guard import Attempt, Scope, Verdict, World, authorise, split_url
from roe.load import SCOPE_FILE, load_scope

RUN_DIR = Path("lab/run")
KILL_FILE = "STOP"
LOG_FILE = "roe.jsonl"
KEY_FILE = RUN_DIR / "lab.key"
TIMEOUT = 5.0
MAX_BODY = 8 * 1024 * 1024
RUN_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,79}")
OWN_HEADERS = frozenset({"host", "connection", "content-length", "transfer-encoding"})
REFUSED = 78  # exit code, SPEC 17


@dataclass(frozen=True)
class Answer:
    status: int
    headers: tuple[tuple[str, str], ...]
    body: bytes


class Refused(Exception):
    def __init__(self, verdict: Verdict) -> None:
        super().__init__(verdict.reason)
        self.verdict = verdict


def challenge_answer(key: bytes, n: str) -> str:
    return hmac.new(key, b"a2a-lab-v1|" + n.encode("ascii"), hashlib.sha256).hexdigest()


def resolve_all(host: str) -> list[str]:
    # Every address of every family: the guard refuses the name if one of them is not the lab's.
    found = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    return list(dict.fromkeys(str(entry[4][0]) for entry in found))


def open_socket(address: str, port: int, timeout: float) -> socket.socket:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.settimeout(timeout)
        sock.connect((address, port))
    except BaseException:
        sock.close()
        raise
    return sock


class _Pinned(HTTPConnection):
    # http.client reads no proxy variable and follows no redirect; this one also looks up no name.
    def __init__(self, address: str, port: int, opener: Callable[..., socket.socket]) -> None:
        super().__init__(address, port, timeout=TIMEOUT)
        self._pin = (address, port)
        self._opener = opener

    def connect(self) -> None:
        self.sock = self._opener(*self._pin, TIMEOUT)


class Counter:
    # One line of 13 digits (milliseconds) per request sent in this run. The harness containers
    # share the file, so the limits hold for the run. Append-only: a crash cannot lower a count.
    WIDTH = 14

    def __init__(self, path: Path) -> None:
        self._path = path

    def read(self, now_ms: int) -> tuple[int, int]:
        data = self._path.read_bytes() if self._path.exists() else b""
        lines = data.split(b"\n")
        if len(data) % self.WIDTH or any(len(x) != 13 or not x.isdigit() for x in lines[:-1]):
            raise ValueError(f"{self._path} is damaged: start a new run")
        # A time in the future (a clock that was set back) counts as just now.
        return len(lines) - 1, sum(int(line) > now_ms - 1000 for line in lines[:-1])

    def add(self, now_ms: int) -> None:
        with self._path.open("ab") as file:
            file.write(b"%013d\n" % now_ms)


class Client:
    """Sends through the guard. `run` names the shared counter; `key` is the lab key."""

    def __init__(
        self,
        scope: Scope | None,
        run: str,
        key: bytes,
        *,
        run_dir: Path = RUN_DIR,
        clock: Callable[[], float] = time.time,
        resolve: Callable[[str], list[str]] = resolve_all,
        connect: Callable[[str, int, float], socket.socket] = open_socket,
        env_names: Callable[[], frozenset[str]] = lambda: frozenset(os.environ),
    ) -> None:
        if not RUN_NAME.fullmatch(run):
            raise ValueError("a run is named with letters, digits, dot, dash and underscore")
        if len(key) < 16:
            raise ValueError("the lab key is missing or shorter than 16 bytes")
        self._scope, self._run, self._key = scope, run, key
        self._dir, self._clock, self._resolve = run_dir, clock, resolve
        self._connect, self._env_names = connect, env_names
        self._counter = Counter(run_dir / f"sent-{run}.count")

    def ask(self, url: str, action: str) -> Verdict:
        """The guard's verdict alone, for a step that is not HTTP. The challenge is counted."""
        with self._locked():
            return self._verdict(url, action)

    def send(
        self,
        method: str,
        url: str,
        action: str,
        headers: Mapping[str, str] | None = None,
        body: bytes | None = None,
    ) -> Answer:
        """One request, or Refused. A redirect is an answer like any other."""
        if any(name.strip().lower() in OWN_HEADERS for name in headers or {}):
            raise ValueError("the client itself sets " + ", ".join(sorted(OWN_HEADERS)))
        with self._locked():
            verdict = self._verdict(url, action)
            if not verdict.allowed or verdict.address is None or verdict.port is None:
                raise Refused(verdict)
            self._counter.add(self._now_ms())
        return self._request(verdict.address, verdict.port, method, url, headers or {}, body)

    def _verdict(self, url: str, action: str) -> Verdict:
        with (self._dir / LOG_FILE).open("a", encoding="ascii") as log:
            now_ms = self._now_ms()
            sent, recent = self._counter.read(now_ms)
            # The challenge of this attempt is a request too. It is counted before the guard is
            # asked, so that challenge and request together stay inside the limits.
            attempt = Attempt(url, action, now_ms // 1000, sent + 1, recent + 1)
            world = World(
                kill_file=self._stopped(),
                env_names=self._env_names(),
                resolve=self._resolve,
                challenge=lambda address, port: self._challenge(address, port, url),
            )
            verdict = authorise(self._scope, attempt, world)
            line = {
                "at": now_ms,
                "run": self._run,
                "action": str(action)[:40],
                # Without the query: a file link carries its MAC there. A URL that cannot be read
                # is not written at all, since it may hold a password.
                "url": url.partition("?")[0] if split_url(url) else None,
                "allowed": verdict.allowed,
                "reason": verdict.reason,
                "address": verdict.address,
                "port": verdict.port,
                "sent": sent,
            }
            log.write(json.dumps(line, sort_keys=True) + "\n")
        return verdict

    def _challenge(self, address: str, port: int, url: str) -> bool:
        self._counter.add(self._now_ms())
        n = secrets.token_hex(16)
        target = f"{url[: len('http://') + len(_authority(url))]}/lab/challenge?n={n}"
        try:
            answer = self._request(address, port, "GET", target, {}, None)
        except (OSError, HTTPException, ValueError):
            return False
        expected = challenge_answer(self._key, n).encode("ascii")
        return answer.status == 200 and hmac.compare_digest(answer.body.strip(), expected)

    def _request(
        self,
        address: str,
        port: int,
        method: str,
        url: str,
        headers: Mapping[str, str],
        body: bytes | None,
    ) -> Answer:
        authority = _authority(url)
        path = url[len("http://") + len(authority) :]
        connection = _Pinned(address, port, self._connect)
        try:
            connection.putrequest(
                method,
                path if path.startswith("/") else "/" + path,
                skip_host=True,
                skip_accept_encoding=True,
            )
            connection.putheader("Host", authority)
            connection.putheader("Connection", "close")
            for name, value in headers.items():
                connection.putheader(name, value)
            if body is not None:
                connection.putheader("Content-Length", str(len(body)))
            connection.endheaders(body)
            response = connection.getresponse()
            content = response.read(MAX_BODY + 1)
            if len(content) > MAX_BODY:
                raise ValueError(f"the answer is longer than {MAX_BODY} bytes")
            return Answer(response.status, tuple(response.getheaders()), content)
        finally:
            connection.close()

    def _stopped(self) -> bool:
        # Only "there is no such file" means no: anything else that cannot be read means stop.
        try:
            os.lstat(self._dir / KILL_FILE)
        except FileNotFoundError:
            return not self._dir.is_dir()
        except OSError:
            return True
        return True

    def _now_ms(self) -> int:
        return int(self._clock() * 1000)

    @contextmanager
    def _locked(self) -> Iterator[None]:
        # One attempt at a time over all harness containers, from reading the count to raising it.
        with (self._dir / f"sent-{self._run}.lock").open("a") as file:
            fcntl.flock(file, fcntl.LOCK_EX)
            yield


def _authority(url: str) -> str:
    return re.split(r"[/?]", url.removeprefix("http://"), maxsplit=1)[0]


def main(argv: list[str] | None = None) -> int:
    # For steps that are not HTTP: exit 0 only if the guard allows the attempt.
    parser = argparse.ArgumentParser(prog="python -m roe.client")
    parser.add_argument("--run", required=True)
    parser.add_argument("--action", required=True)
    parser.add_argument("--url", default="http://api:8000/")
    parser.add_argument("--scope", type=Path, default=SCOPE_FILE)
    parser.add_argument("--key", type=Path, default=KEY_FILE)
    parser.add_argument("--run-dir", type=Path, default=RUN_DIR)
    args = parser.parse_args(argv)
    try:
        client = Client(
            load_scope(args.scope), args.run, args.key.read_bytes(), run_dir=args.run_dir
        )
        verdict = client.ask(args.url, args.action)
    except (OSError, ValueError) as error:
        print(f"refused: {error}", file=sys.stderr)
        return REFUSED
    print(verdict.reason)
    return 0 if verdict.allowed else REFUSED


if __name__ == "__main__":
    sys.exit(main())
