"""Reading `rules/fixtures/*.jsonl`, their late variants, and what each rule must find in them.

A line is an event of SPEC 9.1 in arrival order, or `{"tick": ms}` for the rule in processing time.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

from engine.oracle import Event

ROOT = Path(__file__).resolve().parents[2]
RULES = ROOT / "rules"
FOLDER = RULES / "fixtures"
IDS = [f"R{n:02}" for n in range(1, 13)]
BASE = 1_806_278_400_000

# The firing points of the true positives: group, and milliseconds after time zero.
EXPECTED: dict[str, set[tuple[tuple[str, ...], int]]] = {
    "R01": {(("u-t2-clerk",), 32_000), (("u-t2-clerk",), 40_000)},
    "R02": {(("api", "u-t1-clerk"), 0), (("api", "u-t1-clerk"), 30_000)},
    "R03": {
        (("u-t1-dual", "6f1c0e1e-3c1b-4f0a-9d2e-0b9b6b0e0001"), 5_400_000),
        (("u-t1-dual", "6f1c0e1e-3c1b-4f0a-9d2e-0b9b6b0e0002"), 6_000_000),
    },
    "R04": {(("GET /v1/invoices/{id}",), 0)},
    "R05": {(("api", "u-t1-clerk"), 0)},
    "R06": {(("u-t1-clerk",), 899_000)},
    "R07": {(("api", "u-t1-clerk"), 0), (("api", "u-t1-approver"), 30_000)},
    "R08": {(("068213e1bd3f",), 240_000)},
    "R09": {(("collector", ""), 0), (("collector", ""), 10_000), (("collector", ""), 20_000)},
    "R10": {(("api",), 61_000)},
    "R11": {(("u-t1-clerk",), 0)},
    "R12": {(("a1a1a1a1a1a1",), 2_000)},
}


@dataclass(frozen=True)
class Tick:
    now: int


Line = Event | Tick


def event_of(fields: dict[str, Any]) -> Event:
    return Event(fields["uid"], fields["log_name"], fields["time"], fields["logged_time"], fields)


def read(rule_id: str, kind: str) -> list[Line]:
    text = (FOLDER / f"{rule_id}.{kind}.jsonl").read_text(encoding="utf-8")
    rows = [json.loads(line) for line in text.splitlines()]
    return [Tick(r["tick"]) if "tick" in r else event_of(r) for r in rows]


def events_of(lines: list[Line]) -> list[Event]:
    return [x for x in lines if isinstance(x, Event)]


def ticks_of(lines: list[Line]) -> list[int]:
    return [x.now for x in lines if isinstance(x, Tick)]


def late_variants(lines: list[Line]) -> list[list[Line]]:
    """One variant per event: that event is delivered after all others, one second later."""
    out = []
    last = max(x.logged_time if isinstance(x, Event) else x.now for x in lines) + 1_000
    for i, x in enumerate(lines):
        if isinstance(x, Event):
            moved = replace(x, logged_time=last, fields={**x.fields, "logged_time": last})
            out.append([*lines[:i], *lines[i + 1 :], moved])
    return out
