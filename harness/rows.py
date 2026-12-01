"""`make row ROW=C01.F1 [QUICK=1]` and `make rows [QUICK=1]` (SPEC 11.1, 11.7, 17).

Started once by the owner, at a terminal, who stays at the machine: each start of the lab asks its
question again. Stops at the first refusal of the guard, the interlock or `make lab-up`.

Writes one line per run to `results/rows.csv`, quick runs to `results/quick/rows.csv`. A run that
ended for a technical reason is kept with its error and repeated with the same seed at most once.
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any

from harness.gate import refuse_unless_owner
from harness.host import ROOT, Host, HostError, read_meta
from harness.run import OFF, TWIN, Run, Spec, make_spec, save

SEEDS = (11, 12, 13)
QUICK_SEED = 11
REFUSALS = (75, 78)
COLUMNS = (
    "run", "row", "control", "kind", "build", "scenario", "seed", "outcome", "blocked_by",
    "tenants", "rows", "alert_s", "rule", "wrong_alerts", "contain", "contain_s", "evidence",
    "undo_clean", "without_code_accepted", "error",
)  # fmt: skip


def results_file(quick: bool, base: Path = ROOT / "results") -> Path:
    return base / "quick" / "rows.csv" if quick else base / "rows.csv"


def plan(
    meta: Mapping[str, Any], rows: Sequence[str], quick: bool, done: Sequence[Mapping[str, str]]
) -> list[Spec]:
    """The runs still to make: off runs of each row, and twins that rows with one attack share."""
    made = {(d["row"], d["kind"], d["scenario"], int(d["seed"])) for d in done if not d["error"]}
    specs, twins = [], {(d[2], d[3]) for d in made if d[1] == TWIN}
    for row in rows:
        attack = meta["rows"][row]["scenario"]
        if attack == "none":
            continue  # C09 needs no lab: only its checks run
        for seed in (QUICK_SEED,) if quick else SEEDS:
            if (row, OFF, attack, seed) not in made:
                specs.append(make_spec(meta, row, seed, OFF))
            if (attack, seed) not in twins:
                twins.add((attack, seed))
                specs.append(make_spec(meta, row, seed, TWIN))
    return specs


def read_done(path: Path) -> list[dict[str, str]]:
    if not path.exists():
        return []
    with path.open(encoding="utf-8", newline="") as file:
        return list(csv.DictReader(file))


def append(path: Path, result: Mapping[str, Any]) -> None:
    new = not path.exists()
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8", newline="") as file:
        out = csv.DictWriter(file, COLUMNS, lineterminator="\n", extrasaction="ignore")
        if new:
            out.writeheader()
        out.writerow({k: cell(result.get(k)) for k in COLUMNS})


def cell(value: Any) -> Any:
    """What a cell holds: nothing for None, JSON for the evidence of a run."""
    if isinstance(value, dict):
        return json.dumps(value, sort_keys=True, separators=(",", ":"))
    return "" if value is None else value


def failed(spec: Spec, error: HostError) -> dict[str, Any]:
    return {
        "run": spec.run, "row": spec.row, "control": spec.control, "kind": spec.kind,
        "build": spec.build_name, "scenario": spec.attack, "seed": spec.seed,
        "outcome": "failed", "error": str(error),
    }  # fmt: skip


def carry_out(
    specs: Sequence[Spec],
    play: Callable[[Spec], Mapping[str, Any]],
    keep: Callable[[Mapping[str, Any]], object],
) -> int:
    """All runs in order. 0, or the code of the refusal that stopped them."""
    for spec in specs:
        for attempt in range(2):
            try:
                result = play(spec)
            except HostError as error:
                keep(failed(spec, error))
                if error.code in REFUSALS:
                    print(f"stopped: {error}", file=sys.stderr)
                    return error.code
                continue
            keep(result)
            if result["outcome"] != "failed" or attempt:
                break
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m harness.rows", description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--row")
    group.add_argument("--all", action="store_true")
    parser.add_argument("--quick", action="store_true")
    args = parser.parse_args(argv)
    meta = read_meta()
    rows = list(meta["rows"]) if args.all else [args.row]
    if unknown := [r for r in rows if r not in meta["rows"]]:
        print(f"no such row: {', '.join(unknown)}", file=sys.stderr)
        return 2
    path = results_file(args.quick)
    specs = plan(meta, rows, args.quick, read_done(path))
    for action in sorted({"HEALTH", *(s.action for s in specs)}):
        refuse_unless_owner(action)
    if any(s.drift != "none" for s in specs):
        refuse_unless_owner("DRIFT")
    host = Host()

    def play(spec: Spec) -> Mapping[str, Any]:
        if spec.weak:
            host.script("weak.sh", spec.row)
        return Run(host, spec, meta).play()

    def keep(result: Mapping[str, Any]) -> None:
        save(result)
        append(path, result)

    return carry_out(specs, play, keep)


if __name__ == "__main__":
    sys.exit(main())
