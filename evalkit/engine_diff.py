"""`make engine-diff`: the engine, fixed bins and two engines by others on the same streams.

    uv run --group engine-diff python -m evalkit.engine_diff [--streams N] [--late N] [--out FILE]

Part 1 (T4.21, T4.22): streams in order. Every firing point of every engine is compared with the
oracle's. Part 2 (DETECTION section 5): the same rules under four ways of delivery. The truth is the
oracle over the whole set.

A match is an episode of the oracle. It is missed if an engine raised no alert inside it. An alert
is false if its group has no firing point in the timespan up to the newest event of the alert; false
alerts less than a timespan apart count once. An engine is never charged for repeating an alert.
"""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
from collections import Counter
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from random import Random
from typing import Any

from engine import oracle
from engine.load import SOURCES, load_text
from engine.run import Engine
from engine.store import Event as EngineEvent
from evalkit import others
from evalkit.bins import bin_points
from evalkit.others import Found
from evalkit.streams import KINDS, STEPS, Shape, random_batch, random_shape

LATENESS = 5_000
BATCH = 20  # streams that share one rule and one process
Points = set[oracle.FiringPoint]


def seeded(name: str) -> Random:
    return Random(f"engine-diff {name}")  # noqa: S311  # repeatable streams, nothing secret


def plain(points: Iterable[Any]) -> Found:
    return {(p.group[0], p.time) for p in points}


def engine_points(shape: Shape, events: Iterable[oracle.Event]) -> tuple[Found, Found]:
    """What the engine knows before the end of the stream, and after backfill."""
    engine = Engine([load_text(shape.text, "R99")], dict.fromkeys(SOURCES, LATENESS))
    for e in events:
        engine.push(EngineEvent(e.uid, e.log_name, e.time, e.logged_time, e.fields))
    state: Any = engine.states["R99"]
    before = plain(state.episodes.all_points())
    engine.finish()
    return before, plain(state.episodes.all_points())


def last_steps(shape: Shape, events: Iterable[oracle.Event]) -> Found:
    """Groups and times at which a rule of this kind can fire at all."""
    ordered = shape.kind == "temporal_ordered"
    return {
        (str(e.fields["actor_uid"]), e.time)
        for e in events
        if not ordered or e.fields["activity_name"] == STEPS[shape.steps - 1]
    }


def tied(shape: Shape, events: list[oracle.Event], group: str) -> bool:
    """Do two matching events of the group have the same time?"""
    times = [e.time for e in events if e.fields["actor_uid"] == group]
    return shape.kind == "temporal_ordered" and len(set(times)) < len(times)


# ------------------------------------------------------------------------------ part 1: in order


def in_order(streams: int) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for kind in KINDS:
        draw, count = seeded(f"in order {kind}"), Counter[str]()
        for shape, batch in _batches(draw, kind, streams):
            truth = plain(oracle.firing_points(shape.rule, batch))
            may = last_steps(shape, batch)
            count["streams"] += BATCH
            count["firing points"] += len(truth)
            count["engine: differences"] += len(engine_points(shape, batch)[1] ^ truth)
            with tempfile.TemporaryDirectory() as folder:
                rsigma = others.rsigma_points(shape.text, batch, Path(folder))
            count["RSigma: differences"] += len((rsigma & may) ^ truth)
            count["RSigma: alerts repeated at an earlier step"] += len(rsigma - may)
            sqlite = others.pysigma_points(shape.text, batch)
            count["SQLite: alerts repeated at an earlier step"] += len(sqlite - may)
            differences = (sqlite & may) ^ truth
            on_ties = {d for d in differences if tied(shape, batch, d[0])}
            count["SQLite: differences in a group with a tie"] += len(on_ties)
            count["SQLite: other differences"] += len(differences - on_ties)
        out[kind] = dict(count)
    return out


def _batches(draw: Random, kind: str, streams: int) -> Iterable[tuple[Shape, list[oracle.Event]]]:
    for _ in range(-(-streams // BATCH)):
        shape = random_shape(draw, kind)
        yield shape, random_batch(draw, shape, BATCH)


# ------------------------------------------------------------------------------ part 2: delivery


def as_made(_: Random, e: oracle.Event) -> tuple[int, int]:
    return e.time, 0


def one_second(draw: Random, e: oracle.Event) -> tuple[int, int]:
    return e.time + draw.randrange(1_001), 0


def some_late(draw: Random, e: oracle.Event) -> tuple[int, int]:
    late = draw.random() < 0.15
    return e.time + (draw.randrange(60_000, 300_001) if late else 0), 0


def worst_allowed(_: Random, e: oracle.Event) -> tuple[int, int]:
    """Newest first inside every stretch of the allowed lateness."""
    return e.time // LATENESS, -e.time


MODELS: dict[str, Callable[[Random, oracle.Event], tuple[int, int]]] = {
    "in order": as_made,
    "1 s delay, random": one_second,
    "15 percent late by 60 to 300 s": some_late,
    "worst order within the allowed lateness": worst_allowed,
}


@dataclass
class Tally:
    matches: int = 0
    missed: Counter[str] = field(default_factory=Counter)
    false: Counter[str] = field(default_factory=Counter)

    def judge(self, name: str, shape: Shape, truth: Points, found: Found) -> None:
        for group, first, last in oracle.episodes(truth, shape.window):
            alerts = (t for g, t in found if g == group[0])
            self.missed[name] += not any(first <= t <= last for t in alerts)
        real = plain(truth)
        wrong = {
            oracle.FiringPoint("R99", (g,), t)
            for g, t in found
            if not any(h == g and t - shape.window <= u <= t for h, u in real)
        }
        self.false[name] += len(oracle.episodes(wrong, shape.window))


def delivery(streams: int) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    for name, order in MODELS.items():
        for kind in KINDS:
            draw, tally = seeded(f"{name} {kind}"), Tally()
            for shape, batch in _batches(draw, kind, streams):
                keys = {e.uid: order(draw, e) for e in batch}
                arrived = sorted(batch, key=lambda e: keys[e.uid])
                truth = oracle.firing_points(shape.rule, batch)
                before, after = engine_points(shape, arrived)
                with tempfile.TemporaryDirectory() as folder:
                    rsigma = others.rsigma_points(shape.text, arrived, Path(folder))
                tally.matches += len(oracle.episodes(truth, shape.window))
                tally.judge("engine", shape, truth, after)
                tally.judge("engine before backfill", shape, truth, before)
                tally.judge("BL1 time bins", shape, truth, plain(bin_points(shape.rule, arrived)))
                tally.judge("BL2 RSigma", shape, truth, rsigma)
            result: dict[str, Any] = {"streams": streams, "matches": tally.matches}
            for engine in tally.missed:
                result[engine] = [tally.missed[engine], tally.false[engine]]
            out[f"{name}: {kind}"] = result
    return out


# --------------------------------------------------------------------------------------- output


def report(result: dict[str, Any]) -> str:
    lines = [f"{k}: {v}" for k, v in result["versions"].items()]
    lines += ["", "In order, differences in firing points:", ""]
    for kind, counts in result["in_order"].items():
        lines += [f"| {kind} | |", "|---|---|"]
        lines += [f"| {name} | {number} |" for name, number in counts.items()] + [""]
    lines += ["Delivery models, missed and false of so many matches:", ""]
    names = ["engine", "engine before backfill", "BL1 time bins", "BL2 RSigma"]
    lines += [
        "| Delivery: kind | Matches | " + " | ".join(names) + " |",
        "|---|---|---|---|---|---|",
    ]
    for row, counts in result["delivery"].items():
        cells = [f"{counts[n][0]}, {counts[n][1]}" for n in names]
        lines.append(f"| {row} | {counts['matches']} | " + " | ".join(cells) + " |")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--streams", type=int, default=1_000, help="in order, for each kind")
    parser.add_argument("--late", type=int, default=1_000, help="for each kind and delivery model")
    parser.add_argument("--out", type=Path, help="also write the numbers as JSON")
    args = parser.parse_args(argv)
    from tools.fetch_rsigma import fetch

    fetch()
    result = {
        "versions": {
            "RSigma": others.rsigma_archive()["version"],
            "pySigma": others.pysigma_versions(),
            "date": datetime.now(UTC).date().isoformat(),
        },
        "in_order": in_order(args.streams),
        "delivery": delivery(args.late),
    }
    print(report(result))
    if args.out:
        args.out.write_text(json.dumps(result, indent=1) + "\n", encoding="utf-8")
    wrong = sum(c["engine: differences"] for c in result["in_order"].values())
    wrong += sum(c["engine"][0] + c["engine"][1] for c in result["delivery"].values())
    return 1 if wrong else 0


if __name__ == "__main__":
    sys.exit(main())
