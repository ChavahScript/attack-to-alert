"""Score of detection runs and of the outside lists (EVALUATION 4 and 7), from results/rows/.

What is counted is the variant: seeds of one variant repeat one attack with other knobs.
"""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from math import inf
from pathlib import Path
from typing import Any

from evalkit.score import percentile, wilson

OWN_SEEDS = tuple(range(21, 31))
OUTSIDE_SEEDS = (11, 12, 13)
OWN = ("S01a", "S01b", "S02a", "S02b", "S03", "S04a", "S04b", "S05", "S06a", "S06b")
OUTSIDE = tuple(f"O{n}" for n in range(1, 7))


def load(root: Path, which: str) -> list[dict[str, Any]]:
    """The attack runs of a set. Runs on `main` (twins) are no detection runs."""
    found = []
    for path in sorted((root / "results" / "rows").glob("*/run.json")):
        run = json.loads(path.read_text(encoding="utf-8"))
        own = bool(run.get("drawn")) and not run.get("outside")
        if run["kind"] == "off" and (own if which == "own" else bool(run.get("outside"))):
            found.append(run)
    return found


def lines(runs: Sequence[Mapping[str, Any]], which: str) -> list[str]:
    """One line per variant, and the totals. A failed run counts as a run without a hit."""
    names, seeds = (OWN, OWN_SEEDS) if which == "own" else (OUTSIDE, OUTSIDE_SEEDS)
    key = "scenario" if which == "own" else "outside"
    out, every, hits, total = [], 0, 0, 0
    seconds: list[float] = []
    for name in names:
        mine = [r for r in runs if r[key] == name and r["seed"] in seeds]
        if len({r["seed"] for r in mine}) < len(mine):
            raise ValueError(f"{name}: a seed was run twice")
        if not mine:
            out.append(f"{name}: not run")
            continue
        k = sum(r["alert_s"] is not None for r in mine)
        worked = sum(r["outcome"] == "worked" for r in mine)
        every += k == len(seeds)
        hits, total = hits + k, total + len(mine)
        seconds += [inf if r["alert_s"] is None else r["alert_s"] for r in mine]
        out.append(f"{name}: {k} of {len(mine)} runs with a hit, worked in {worked}")
    if not total:
        return [*out, "nothing was run"]
    complete = total == len(names) * len(seeds)
    interval = wilson(every, len(names)) if complete else None
    shown = f" ({interval[0]} to {interval[1]})" if interval else ", set not complete"
    middle, late = percentile(seconds, 50), percentile(seconds, 90)
    return [
        *out,
        f"hit in every run: {every} of {len(names)} variants{shown};"
        f" {hits} of {total} runs; seconds p50 {middle:.1f}, p90 {late:.1f}",
    ]
