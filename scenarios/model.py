"""Scenario files, knobs, markers, and the routes a step may use (SPEC 5.5, 11; SCENARIOS 1)."""

from __future__ import annotations

import re
import secrets
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from random import Random
from typing import Any

import yaml

FOLDER = Path(__file__).resolve().parent
SCENARIOS = ("S01", "S02", "S03", "S04", "S05", "S06")
RUN_FOLDER = Path("lab/run/runs")  # inside the harness box; never in the repository
LAYERS = frozenset({"token", "authz", "rls", "model", "grant", "no_secret"})
_ID = r"[A-Za-z0-9._~-]{1,100}"
# The 14 routes of SPEC 5.5 and /v1/download, which is signed.
ROUTES: Mapping[str, str] = {
    "GET /v1/invoices": r"GET /v1/invoices",
    "POST /v1/invoices": r"POST /v1/invoices",
    "GET /v1/invoices/{id}": rf"GET /v1/invoices/{_ID}",
    "PATCH /v1/invoices/{id}": rf"PATCH /v1/invoices/{_ID}",
    "POST /v1/invoices/{id}/submit": rf"POST /v1/invoices/{_ID}/submit",
    "POST /v1/invoices/{id}/approve": rf"POST /v1/invoices/{_ID}/approve",
    "POST /v1/invoices/{id}/reject": rf"POST /v1/invoices/{_ID}/reject",
    "GET /v1/vendors/{id}": rf"GET /v1/vendors/{_ID}",
    "POST /v1/vendors/{id}/bank-changes": rf"POST /v1/vendors/{_ID}/bank-changes",
    "POST /v1/bank-changes/{id}/approve": rf"POST /v1/bank-changes/{_ID}/approve",
    "POST /v1/files/{id}/link": rf"POST /v1/files/{_ID}/link",
    "PUT /v1/users/{id}/roles": rf"PUT /v1/users/{_ID}/roles",
    "POST /v1/users/{id}/revoke-sessions": rf"POST /v1/users/{_ID}/revoke-sessions",
    "GET /v1/audit": r"GET /v1/audit",
    "GET /v1/download": r"GET /v1/download",
}


class InvalidScenario(ValueError):
    """A scenario file, a request list or a knob that does not have the fixed form."""


def route_of(method: str, path: str) -> str:
    """The route of a request, or InvalidScenario: a step may not send anything else.

    `path` is a path and nothing more: no host, no query, no fragment, no dot segment.
    """
    if path.startswith("/") and ".." not in path.split("/"):
        for route, pattern in ROUTES.items():
            if re.fullmatch(pattern, f"{method} {path}"):
                return route
    raise InvalidScenario(f"not one of the routes: {method[:10]} {path[:60]!r}")


@dataclass(frozen=True)
class Knob:
    default: Any
    low: int | None = None
    high: int | None = None
    values: tuple[Any, ...] = ()


@dataclass(frozen=True)
class Variant:
    id: str  # "a", "b" or "" for a scenario with one form
    build: tuple[str, ...]  # patches and drifts of the build where it works
    blocked_by: str  # the layer that stops it on main
    attacker: str
    oracle: str
    expected_on_main: str
    expected_on_weak: str
    twin: str


@dataclass(frozen=True)
class Scenario:
    id: str
    name: str
    action: str  # what the guard is asked for
    variants: Mapping[str, Variant]
    knobs: Mapping[str, Knob]

    def variant(self, name: str) -> Variant:
        if name not in self.variants:
            raise InvalidScenario(f"{self.id} has no variant {name!r}")
        return self.variants[name]


def split_attack(attack: str) -> tuple[str, str]:
    """`S01a` is (S01, a); `S03` is (S03, '')."""
    found = re.fullmatch(r"(S0[1-6])([ab]?)", attack)
    if not found:
        raise InvalidScenario(f"not an attack: {attack!r}")
    return found.group(1), found.group(2)


def load(scenario: str, folder: Path = FOLDER) -> Scenario:
    if scenario not in SCENARIOS:
        raise InvalidScenario(f"not a scenario: {scenario!r}")
    data = yaml.safe_load((folder / f"{scenario}.yaml").read_text(encoding="utf-8"))
    return parse(data)


def parse(data: Mapping[str, Any]) -> Scenario:
    keys = {"id", "name", "action", "preconditions", "steps", "variants", "knobs"}
    if not isinstance(data, Mapping) or set(data) != keys:
        raise InvalidScenario(f"a scenario has exactly the keys {sorted(keys)}")
    if data["id"] not in SCENARIOS or data["action"] != data["id"]:
        raise InvalidScenario("id and action must be one of S01 to S06, and equal")
    try:
        variants = {
            name: Variant(id=name, **{**v, "build": tuple(v["build"])})
            for name, v in data["variants"].items()
        }
        knobs = {
            name: Knob(**{**k, "values": tuple(k.get("values", ()))})
            for name, k in data["knobs"].items()
        }
    except (TypeError, KeyError, AttributeError) as error:
        raise InvalidScenario(f"{data['id']}: {error}") from None
    for variant in variants.values():
        if variant.blocked_by not in LAYERS:
            raise InvalidScenario(f"{data['id']}: unknown layer {variant.blocked_by!r}")
    for name, knob in knobs.items():
        if (knob.low is None) == (not knob.values) or not _fits(knob, knob.default):
            raise InvalidScenario(f"{data['id']}: knob {name} needs a range or values, and fits")
    return Scenario(data["id"], data["name"], data["action"], variants, knobs)


def _fits(knob: Knob, value: Any) -> bool:
    if knob.values:
        return value in knob.values
    return type(value) is int and knob.low is not None and knob.low <= value <= (knob.high or 0)


def draw(scenario: Scenario, seed: int, table_row: bool) -> dict[str, Any]:
    """The knobs of a run: the defaults for a table row, else drawn from the seed (SPEC 11.1)."""
    if table_row:
        return {name: knob.default for name, knob in scenario.knobs.items()}
    random = Random(f"{scenario.id}|{seed}")  # noqa: S311 - repeatable on purpose
    return {
        name: random.choice(knob.values) if knob.values else random.randint(knob.low, knob.high)  # type: ignore[arg-type]
        for name, knob in scenario.knobs.items()
    }


def new_marker() -> str:
    """Unique to one run; stands in memo fields or in an account token (SPEC 1.2)."""
    return f"RUNMARK-{secrets.token_hex(8)}"
