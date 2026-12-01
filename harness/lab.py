"""The real `Lab` of the steps: every request through the guarded client (SPEC 3.5).

It knows two names, `api` and `idp`, and paces itself below the limits of the scope: a request and
its challenge are two, so one request every quarter of a second.
"""

from __future__ import annotations

import json
import os
import time
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any, Protocol
from urllib.parse import quote, urlencode

from roe.client import Answer, Refused
from scenarios.model import RUN_FOLDER, InvalidScenario, route_of
from scenarios.steps.base import Reply

API, IDP = "http://api:8000", "http://idp:8081"
GAP = 0.25
PATIENCE = 5


class Client(Protocol):
    def send(
        self,
        method: str,
        url: str,
        action: str,
        headers: Mapping[str, str] | None = None,
        body: bytes | None = None,
    ) -> Answer: ...


class GuardedLab:
    def __init__(
        self,
        client: Client,
        action: str,
        folder: Path,
        log_file: Path,
        *,
        sleep: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._client, self._action = client, action
        self._folder, self._log_file = folder, log_file
        self._sleep, self._clock = sleep, clock
        self._last = 0.0

    def token(
        self,
        sub: str,
        *,
        audience: str | list[str] = "payables-api",
        client: str = "payables-web",
        mfa: bool = True,
    ) -> str:
        body = {"sub": sub, "audience": audience, "client": client, "mfa": mfa}
        answer = self._guarded("POST", f"{IDP}/token", {}, body)
        if answer.status != 200:
            raise RuntimeError(f"the issuer answered {answer.status}")
        return str(json.loads(answer.body)["access_token"])

    def send(
        self,
        token: str,
        method: str,
        path: str,
        *,
        body: Mapping[str, Any] | None = None,
        query: Mapping[str, str] | None = None,
        agent: str = "",
    ) -> Reply:
        route_of(method, path)
        url = API + path + (f"?{urlencode(query)}" if query else "")
        headers = {"Authorization": f"Bearer {token}"} if token else {}
        if agent:
            headers["User-Agent"] = agent
        answer = self._guarded(method, url, headers, body)
        ids = [value for name, value in answer.headers if name.lower() == "x-request-id"]
        return Reply(answer.status, answer.body.decode("utf-8", "replace"), ids[0] if ids else "")

    def _guarded(
        self, method: str, url: str, headers: Mapping[str, str], body: Mapping[str, Any] | None
    ) -> Answer:
        data = None
        more = dict(headers)
        if body is not None:
            data = json.dumps(body).encode()
            more["Content-Type"] = "application/json"
        for attempt in range(PATIENCE):
            pause = self._last + GAP - self._clock()
            if pause > 0:
                self._sleep(pause)
            try:
                return self._client.send(method, url, self._action, more, data)
            except Refused as refused:
                # People on the other containers share the limit. Everything else ends the run.
                if refused.verdict.reason != "rate" or attempt == PATIENCE - 1:
                    raise
                self._sleep(1.1)
            finally:
                self._last = self._clock()
        raise AssertionError("unreachable")

    def wait(self, seconds: float) -> None:
        self._sleep(seconds)

    def now_ms(self) -> int:
        return int(self._clock() * 1000)

    def log_text(self) -> str:
        return self._log_file.read_text(encoding="utf-8", errors="replace")

    def keep(self, name: str, value: str) -> None:
        path = self._secret(name)
        path.parent.mkdir(parents=True, exist_ok=True)
        with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as file:
            file.write(value)

    def kept(self, name: str) -> str:
        return self._secret(name).read_text(encoding="ascii")

    def _secret(self, name: str) -> Path:
        if not name.isalnum():
            raise InvalidScenario("a kept token has a plain name")
        return self._folder / f"{name}.token"


def run_folder(run: str, base: Path = RUN_FOLDER) -> Path:
    return base / quote(run, safe="")
