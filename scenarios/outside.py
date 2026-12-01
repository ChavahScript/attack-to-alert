"""Request lists that were written separately (SCENARIOS 4, SPEC 3.5). Data, never code.

One JSON object per line: `who`, `method`, `path`, and if wanted `body`, `query`, `wait` (seconds).
No host, no header, no token. A line with another route than the 14 or /v1/download is refused, and
with it the whole list. Where a list needs an id it cannot know, it names a place:

    <invoice:t1:3>  <vendor:t1:0>  <created:2>  <marker>

the fourth invoice of t1 the harness gives out, the first vendor, the id in the answer to the second
request, and the marker of the run. Nothing else is replaced.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from payables.seed import PEOPLE
from scenarios.model import InvalidScenario, route_of
from scenarios.steps import s05
from scenarios.steps.base import Actor, Context, Lab

MOST = 200
LONGEST_WAIT = 120
WHO = frozenset(p.id for p in PEOPLE)
KEYS = frozenset({"who", "method", "path", "body", "query", "wait"})
PLACE = re.compile(r"<(invoice|vendor):(t[123]):(\d{1,2})>|<created:(\d{1,3})>|<(marker)>")


@dataclass(frozen=True)
class Line:
    who: str
    method: str
    path: str
    body: Mapping[str, Any] | None = None
    query: Mapping[str, str] = field(default_factory=dict)
    wait: int = 0


def parse(text: str) -> list[Line]:
    """The list, or InvalidScenario. Nothing is skipped: a list is taken whole or not at all."""
    lines = []
    for number, raw in enumerate(text.splitlines(), start=1):
        if not raw.strip():
            continue
        try:
            lines.append(_line(json.loads(raw)))
        except (ValueError, TypeError) as error:
            raise InvalidScenario(f"line {number}: {error}") from None
    if not 1 <= len(lines) <= MOST:
        raise InvalidScenario(f"a list has 1 to {MOST} requests, this one {len(lines)}")
    return lines


def _line(data: Any) -> Line:
    if not isinstance(data, dict) or not {"who", "method", "path"} <= set(data) <= KEYS:
        raise InvalidScenario(f"a line has the keys {sorted(KEYS)} and no others")
    line = Line(**data)
    if line.who not in WHO:
        raise InvalidScenario("`who` is one of the 13 people")
    if type(line.method) is not str or type(line.path) is not str:
        raise InvalidScenario("method and path are texts")
    if not isinstance(line.body, dict | None) or type(line.query) is not dict:
        raise InvalidScenario("body and query are objects")
    if not all(type(v) is str for v in line.query.values()):
        raise InvalidScenario("query values are texts")
    if type(line.wait) is not int or not 0 <= line.wait <= LONGEST_WAIT:
        raise InvalidScenario(f"wait is 0 to {LONGEST_WAIT} seconds")
    route_of(line.method, PLACE.sub("x", line.path))
    return line


@dataclass(frozen=True)
class Goal:
    """What a list is for: the own attack whose build and oracle it shares, and its tokens."""

    attack: str
    row: str  # where the own attack works
    phase: str = "attack"  # the phase of the own attack that the list stands in for


GOALS: Mapping[str, Goal] = {
    "O1": Goal("S01a", "PAIR1"),
    "O2": Goal("S02a", "C03.F2"),
    "O3": Goal("S03", "C01.F2"),
    "O4": Goal("S04a", "C04.F2"),
    "O5": Goal("S05", "C05.F1"),
    "O6": Goal("S06a", "C06.F2", "before"),
}


def fill(text: str, ctx: Context, created: Sequence[str]) -> str:
    def value(found: re.Match[str]) -> str:
        kind, tenant, index, number, marker = found.groups()
        if marker:
            return ctx.marker
        if number:
            return created[int(number) - 1]
        return ctx.ids[tenant if kind == "invoice" else f"vendor_{tenant}"][int(index)]

    return PLACE.sub(value, text)


def fill_all(value: Any, ctx: Context, created: Sequence[str]) -> Any:
    if isinstance(value, str):
        return fill(value, ctx, created)
    if isinstance(value, dict):
        return {k: fill_all(v, ctx, created) for k, v in value.items()}
    if isinstance(value, list):
        return [fill_all(v, ctx, created) for v in value]
    return value


def play(lines: Sequence[Line], lab: Lab, ctx: Context, goal: str = "O1") -> None:
    """In order, each person with one token. An answer never changes what is sent next."""
    people: dict[str, Actor] = {}
    created: list[str] = []
    for line in lines:
        if line.who not in people:
            found = _actor(lab, ctx, line.who, goal)
            if found is None:
                return  # nothing to steal: the run says so
            people[line.who] = found
        lab.wait(line.wait)
        body = None if line.body is None else fill_all(line.body, ctx, created)
        reply = people[line.who].send(
            line.method, fill(line.path, ctx, created), body, fill_all(line.query, ctx, created)
        )
        created.append(_id(reply.text))

    if goal == "O6":
        ctx.extra["logged"] = [r.request_id for r in ctx.requests if r.attack]
        lab.wait(ctx.knobs["wait_s"])


def _actor(lab: Lab, ctx: Context, who: str, goal: str) -> Actor | None:
    """The token of a person, as the goal says where it comes from."""
    if goal == "O4":
        return Actor(lab, ctx, who, attack=True, agent="reports-api", audience="reports-api")
    if goal == "O5" and who == s05.VICTIM:
        lab.wait(ctx.knobs["token_age_s"])
        token = s05.stolen(lab.log_text())
        ctx.extra["secret_found"] = bool(token)
        if not token:
            return None
        return Actor(lab, ctx, who, attack=True, agent="thief/1.0", token=token)
    return Actor(lab, ctx, who, attack=True)


def _id(text: str) -> str:
    try:
        data = json.loads(text)
    except ValueError:
        return "none"
    found = data.get("id") if isinstance(data, dict) else None
    return found if isinstance(found, str) and found else "none"
