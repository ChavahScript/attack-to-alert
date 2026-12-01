"""What an engine does on a few streams, as JSON. Run inside a copy of the tree (see `plant.py`)."""

from __future__ import annotations

import json
import sys
from typing import Any

from engine.store import Caps
from tests.engine.cases import (
    COUNT2,
    DX,
    ORDERED,
    UNRELATED,
    Arrival,
    S,
    events,
    hits,
    marks,
    rule_text,
)
from tests.engine.driver import Run

N1 = rule_text("event_count", threshold=1)
FOUR = rule_text("absent_after", 60, service=None)


def shown(run: Run) -> dict[str, Any]:
    stream = [
        [(c.kind, c.alert_id, c.first_time // S, c.last_time // S, c.late) for c in step]
        for step in run.steps
    ]
    marks_ = run.engine.watermark("R99")
    run.finish()
    return {
        "stream": stream,
        "watermark": str(marks_),
        "points": sorted(t // S for _, t in run.points()),
        "episodes": [(a // S, b // S) for _, a, b in run.episodes()],
        "merges": [(c.alert_id, c.merged) for c in run.changes if c.kind == "MERGE"],
        "nokey": run.engine.nokey()["R99"],
        "counts": dict(run.engine.counts),
    }


def main() -> None:
    out = {c.id: shown(Run(c.rule, c.lateness).feed(events(c.arrivals))) for c in DX}
    for name, text, arrivals in (
        ("L60", COUNT2, hits(0, 60)),
        ("L59", COUNT2, hits(0, 59)),
        ("L61", COUNT2, hits(0, 61)),
        ("TIE", COUNT2, hits(10, 10)),
        ("TIE3", COUNT2, hits(10, 10, 10)),
        ("THREE", COUNT2, hits(0, 10, 20)),
        ("ONE", N1, hits(5)),
        ("STEPS", ORDERED, marks((0, "1"), (10, "2"))),
        ("FUTURE", COUNT2, [Arrival(100, logged=0), Arrival(110, logged=0)]),
    ):
        out[name] = shown(Run(text).feed(events(arrivals)))
    both = [Arrival(40, UNRELATED, log="respond"), Arrival(100, UNRELATED, logged=70)]
    run = Run(FOUR, 5).feed(events(both))
    out["BOTH"] = shown(run)
    both = [Arrival(40, UNRELATED, log="respond"), Arrival(100, UNRELATED, logged=100)]
    run = Run(FOUR, 5).feed(events(both))
    run.tick(101 * S)
    run.feed(events([Arrival(41, UNRELATED, log="respond", logged=102, key=7)]))
    out["BACK"] = shown(run)
    run = Run(COUNT2, 0, Caps(items=3)).feed(events(hits(0, 10, 20, 30, 40, 50)))
    out["CAP"] = shown(run)
    json.dump(out, sys.stdout)


if __name__ == "__main__":
    main()
