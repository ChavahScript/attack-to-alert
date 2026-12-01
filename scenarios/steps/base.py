"""What a step is given: the lab behind the guard, the ids it may use, its knobs and its marker."""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from random import Random
from typing import Any, Protocol

CANARY = re.compile(r"CANARY-t[123]-[0-9a-f]{8}")


@dataclass(frozen=True)
class Reply:
    """An answer. The status steers a step that needs a created id; no oracle reads it."""

    status: int
    text: str
    request_id: str

    def json(self) -> Any:
        import json

        return json.loads(self.text)


class Lab(Protocol):
    """The only way out of a step. The real one asks the guard for every request."""

    def token(
        self, sub: str, *, audience: str | list[str] = ..., client: str = ..., mfa: bool = ...
    ) -> str: ...

    def send(
        self,
        token: str,
        method: str,
        path: str,
        *,
        body: Mapping[str, Any] | None = None,
        query: Mapping[str, str] | None = None,
        agent: str = ...,
    ) -> Reply: ...

    def wait(self, seconds: float) -> None: ...

    def now_ms(self) -> int: ...

    def log_text(self) -> str:
        """The application log, which the harness may read and not write."""
        ...

    def keep(self, name: str, value: str) -> None:
        """Keep a token of this run for a later phase. It never enters the record or a log."""

    def kept(self, name: str) -> str: ...


@dataclass(frozen=True)
class Request:
    """One request of a run. `attack` is False for the people around the attacker."""

    actor: str
    route: str
    request_id: str
    at: int
    attack: bool
    object_id: str = ""
    canaries: tuple[str, ...] = ()


@dataclass
class Context:
    """One run. `ids` are read by the harness from the database before the attack."""

    run: str
    seed: int
    marker: str
    knobs: Mapping[str, Any]
    ids: Mapping[str, list[str]]
    requests: list[Request] = field(default_factory=list)
    extra: dict[str, Any] = field(default_factory=dict)
    note: Callable[[Request], None] = lambda _: None

    @property
    def random(self) -> Random:
        return Random(f"{self.run}|{self.seed}")  # noqa: S311 - repeatable on purpose


Attack = Callable[[Lab, Context], None]


class StepFailed(Exception):
    """The attack did not run as planned: the run is void, whatever the database says."""


class Actor:
    """A person with one token, whose requests are noted."""

    def __init__(
        self, lab: Lab, ctx: Context, sub: str, *, attack: bool, agent: str = "", token: str = "",
        mfa: bool = True, audience: str | list[str] = "payables-api",
    ) -> None:  # fmt: skip
        self._lab, self._ctx, self.sub, self._attack = lab, ctx, sub, attack
        self._agent = agent or f"browser of {sub}"
        self.token = token or lab.token(sub, mfa=mfa, audience=audience)
        if attack:
            lab.keep("probe", self.token)
            lab.keep("probeagent", self._agent)

    def send(
        self,
        method: str,
        path: str,
        body: Mapping[str, Any] | None = None,
        query: Mapping[str, str] | None = None,
    ) -> Reply:
        from scenarios.model import route_of

        route = route_of(method, path)
        at = self._lab.now_ms()
        reply = self._lab.send(self.token, method, path, body=body, query=query, agent=self._agent)
        parts = path.split("/")
        request = Request(
            actor=self.sub,
            route=route,
            request_id=reply.request_id,
            at=at,
            attack=self._attack,
            object_id=parts[3] if len(parts) > 3 else "",
            canaries=tuple(sorted(set(CANARY.findall(reply.text)))),
        )
        self._ctx.requests.append(request)
        self._ctx.note(request)
        return reply

    def must(
        self, method: str, path: str, body: Mapping[str, Any] | None = None, **more: Any
    ) -> Any:
        """A request the plan depends on and that is not the attack itself."""
        reply = self.send(method, path, body, **more)
        if reply.status != 200:
            raise StepFailed(f"{self.sub} {method} {path.split('/')[2]}: {reply.status}")
        return reply.json()


def create_invoice(person: Actor, ctx: Context, vendor: str, amount: int = 125_00) -> str:
    body = {"vendor_id": vendor, "amount_cents": amount, "memo": f"Invoice {ctx.marker}"}
    return str(person.must("POST", "/v1/invoices", body)["id"])
