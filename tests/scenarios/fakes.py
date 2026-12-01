"""A lab that is no lab: it keeps what was sent and answers what it was told to."""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from math import ceil
from typing import Any

from scenarios.model import draw, load, split_attack
from scenarios.steps.base import Context, Reply

IDS = {
    **{t: [f"{t}-inv-{n}" for n in range(20)] for t in ("t1", "t2", "t3")},
    "vendor_t1": ["t1-ven-0", "t1-ven-1"],
    "submitted_by_dual": ["t1-dual-0"],
}


@dataclass
class Sent:
    token: str
    method: str
    path: str
    body: Any
    query: Any
    agent: str


def agreeable(_: Sent) -> Reply:
    return Reply(200, json.dumps({"id": "made-1", "items": []}), "")


@dataclass
class FakeLab:
    answer: Callable[[Sent], Reply] = agreeable
    log: str = ""
    sent: list[Sent] = field(default_factory=list)
    tokens: list[tuple[str, Any]] = field(default_factory=list)
    waited: list[float] = field(default_factory=list)
    secrets: dict[str, str] = field(default_factory=dict)
    time_ms: int = 1_806_300_000_000

    def token(
        self, sub: str, *, audience: Any = "payables-api", client: str = "payables-web",
        mfa: bool = True,
    ) -> str:  # fmt: skip
        self.tokens.append((sub, audience))
        return f"token-{len(self.tokens)}-{sub}"

    def send(
        self, token: str, method: str, path: str, *, body: Any = None,
        query: Mapping[str, str] | None = None, agent: str = "",
    ) -> Reply:  # fmt: skip
        self.sent.append(Sent(token, method, path, body, query, agent))
        self.time_ms += 250
        reply = self.answer(self.sent[-1])
        return Reply(reply.status, reply.text, reply.request_id or f"req-{len(self.sent)}")

    def wait(self, seconds: float) -> None:
        self.waited.append(seconds)
        self.time_ms += ceil(seconds * 1000)

    def now_ms(self) -> int:
        return self.time_ms

    def log_text(self) -> str:
        return self.log

    def keep(self, name: str, value: str) -> None:
        self.secrets[name] = value

    def kept(self, name: str) -> str:
        return self.secrets[name]


def context(attack: str, seed: int = 11, **knobs: Any) -> Context:
    values = draw(load(split_attack(attack)[0]), seed, table_row=True) | knobs
    return Context("run-1", seed, "RUNMARK-0123456789abcdef", values, IDS)
