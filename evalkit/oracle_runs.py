"""`make engine-oracle`: the engine against the oracle on many random streams (SPEC 10.6).

    python -m evalkit.oracle_runs [--streams 2000] [--out results/engine-oracle.json]

For each of three kinds of rules and four ways of delivery so many streams with random rules, ties,
missing values and exact window lengths. Compared are the firing points after backfill with those
that the meaning alone gives; nothing else is run. Absence and silence are in the property tests
(T4.02 to T4.10). The streams come from fixed seeds, so the same commit gives the same numbers.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from collections import Counter
from pathlib import Path

from engine import oracle
from evalkit.engine_diff import BATCH, MODELS, engine_points, plain, seeded
from evalkit.streams import KINDS, random_batch, random_shape

ROOT = Path(__file__).resolve().parents[1]


def compare(name: str, kind: str, streams: int) -> Counter[str]:
    draw, count = seeded(f"oracle {name} {kind}"), Counter[str]()
    order = MODELS[name]
    for _ in range(-(-streams // BATCH)):
        shape = random_shape(draw, kind)
        batch = random_batch(draw, shape, BATCH)
        keys = {e.uid: order(draw, e) for e in batch}
        arrived = sorted(batch, key=lambda e: keys[e.uid])
        truth = plain(oracle.firing_points(shape.rule, batch))
        before, after = engine_points(shape, arrived)
        count["streams"] += BATCH
        count["events"] += len(batch)
        count["firing points"] += len(truth)
        count["differences"] += len(after ^ truth)
        count["not yet known before backfill"] += len(truth - before)
        count["wrong before backfill"] += len(before - truth)
    return count


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m evalkit.oracle_runs", description=__doc__)
    parser.add_argument("--streams", type=int, default=2_000, help="for each kind and delivery")
    parser.add_argument("--out", type=Path)
    args = parser.parse_args(argv)
    done = {f"{n}: {k}": compare(n, k, args.streams) for n in MODELS for k in KINDS}
    total: Counter[str] = Counter()
    for name, count in done.items():
        total.update(count)
        print(f"{name}: {dict(count)}")
    print(f"total: {dict(total)}")
    if args.out:
        head = subprocess.run(
            ["git", "-C", str(ROOT), "rev-parse", "HEAD"],
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()
        result = {"commit": head, "total": total, **done}
        args.out.write_text(json.dumps(result, indent=1) + "\n", encoding="utf-8")
    return 1 if total["differences"] else 0


if __name__ == "__main__":
    sys.exit(main())
