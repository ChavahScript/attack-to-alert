"""`make row ROW=C01.F1 [QUICK=1]` and `make rows [QUICK=1]` (SPEC 11.1, 11.7, 17).

Started once by the owner, at a terminal, who stays at the machine: each start of the lab asks its
question again. Stops at the first refusal of the guard, the interlock or `make lab-up`. Started
again, it goes on with the runs that are missing.

Writes one line per run to `results/rows.csv`, quick runs to `results/quick/rows.csv`. A run that
ended for a technical reason is kept with its error and repeated with the same seed at most once.
The rows of C09 have no lab: their checks run on the scan documents of a CI run (`--findings`).
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import secrets
import subprocess
import sys
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any

from evalkit.freeze import digest
from harness.gate import refuse_unless_owner
from harness.heldout import opened
from harness.host import ROOT, RUN, Host, HostError, database_ready, patch_file, read_meta
from harness.run import OFF, RESULTS, TWIN, Run, Spec, make_spec, save

SEEDS = (11, 12, 13)
QUICK_SEED = 11
QUICK, FULL = "quick", "full"
NO_LAB = "none"  # the attack of a row that needs no lab
# A refusal, or a machine on which the next run would end the same way.
REFUSALS = (65, 69, 75, 78)
COLUMNS = (
    "mode", "commit", "frozen",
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
        if attack == NO_LAB:
            continue  # only its checks run: plan_without_lab
        for seed in (QUICK_SEED,) if quick else SEEDS:
            if (row, OFF, attack, seed) not in made:
                specs.append(make_spec(meta, row, seed, OFF))
            if (attack, seed) not in twins:
                twins.add((attack, seed))
                specs.append(make_spec(meta, row, seed, TWIN))
    return specs


def plan_without_lab(
    meta: Mapping[str, Any], rows: Sequence[str], done: Sequence[Mapping[str, str]]
) -> list[Spec]:
    """One run of each row and one of `main`: nothing in it depends on a seed."""
    made = {(d["kind"], d["row"]) for d in done if not d["error"]}
    made |= {(TWIN, d["control"]) for d in done if d["kind"] == TWIN and not d["error"]}
    specs = []
    for row in rows:
        entry = meta["rows"][row]
        if entry["scenario"] != NO_LAB:
            continue
        for kind, key in ((OFF, row), (TWIN, entry["control"])):
            if (kind, key) in made:
                continue
            made.add((kind, key))
            specs.append(
                Spec(
                    run=f"{row}-{kind}-{QUICK_SEED}-{secrets.token_hex(3)}", row=row,
                    control=entry["control"], attack=NO_LAB, seed=QUICK_SEED, kind=kind,
                    build=tuple(entry["build"]) if kind == OFF else (),
                    controls=(entry["control"],),
                )
            )  # fmt: skip
    return specs


def without_lab(
    host: Host, meta: Mapping[str, Any], spec: Spec, findings: Path, folder: Path = RESULTS
) -> dict[str, Any]:
    patches = [patch_file(meta, p) for p in spec.build]
    evidence = host.checks(spec.run, spec.controls, patches, folder / spec.run, findings)
    return {
        "run": spec.run, "row": spec.row, "control": spec.control, "kind": spec.kind,
        "build": spec.build_name, "scenario": spec.attack, "seed": spec.seed, "wrong_alerts": 0,
        "contain": "n/a", "evidence": evidence, "error": "",
    }  # fmt: skip


def carried_over(
    quick: Sequence[Mapping[str, str]], done: Sequence[Mapping[str, str]], commit: str, frozen: str
) -> list[dict[str, str]]:
    """Going on from quick to full: on the same commit and rules, the runs of seed 11 stay."""
    there = {d["run"] for d in done}
    return [
        {**d, "mode": FULL} for d in quick
        if (d["commit"], d["frozen"]) == (commit, frozen) and d["run"] not in there
    ]  # fmt: skip


def head() -> str:
    return subprocess.run(
        ["git", "-C", str(ROOT), "rev-parse", "HEAD"], check=True, capture_output=True, text=True
    ).stdout.strip()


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
    stopped: Callable[[], bool] = lambda: False,
) -> int:
    """All runs in order. 0, or the code of the refusal that stopped them."""
    for spec in specs:
        for attempt in range(2):
            if stopped():
                print("stopped: lab/run/STOP is there (make stop)", file=sys.stderr)
                return 78
            try:
                result = play(spec)
            except HostError as error:
                keep(failed(spec, error))
                if error.code in REFUSALS:
                    print(f"stopped: {error}", file=sys.stderr)
                    return error.code
                continue
            keep(result)
            if "Refused: " in str(result.get("error")):
                print(f"stopped: the guard refused, {result['error']}", file=sys.stderr)
                return 78
            if result.get("outcome") != "failed" or attempt:
                break
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m harness.rows", description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--row")
    group.add_argument("--all", action="store_true")
    parser.add_argument("--quick", action="store_true")
    parser.add_argument("--findings", type=Path, help="scan documents, for the rows of C09")
    args = parser.parse_args(argv)
    meta = read_meta()
    rows = list(meta["rows"]) if args.all else [args.row]
    if unknown := [r for r in rows if r not in meta["rows"]]:
        print(f"no such row: {', '.join(unknown)}", file=sys.stderr)
        return 2
    path, mode = results_file(args.quick), QUICK if args.quick else FULL
    done = read_done(path)
    specs = plan(meta, rows, args.quick, done)
    static = plan_without_lab(meta, rows, done)
    if args.findings is not None and not args.findings.is_dir():
        print(f"no folder {args.findings}", file=sys.stderr)
        return 2
    if static and args.findings is None:
        names = ", ".join(sorted({s.row for s in static}))
        print(f"left out, they need FINDINGS=<scan documents of a CI run>: {names}")
        static = []
    for action in sorted({"HEALTH", *(s.action for s in specs)}):
        refuse_unless_owner(action)
    if any(s.drift != "none" for s in specs):
        refuse_unless_owner("DRIFT")
    if not database_ready():
        print("make dev-up first: the checks of a row need its database", file=sys.stderr)
        return 69
    host, commit, frozen = Host(), head(), digest(ROOT)
    if not args.quick:
        for line in carried_over(read_done(results_file(True)), done, commit, frozen):
            append(path, line)
        specs = plan(meta, rows, False, read_done(path))

    def play(spec: Spec) -> Mapping[str, Any]:
        if spec.attack == NO_LAB:
            return without_lab(host, meta, spec, args.findings.resolve())
        if spec.weak:
            host.script("weak.sh", spec.row)
        return Run(host, spec, meta).play()

    def keep(result: Mapping[str, Any]) -> None:
        save(result)
        append(path, {**result, "mode": mode, "commit": commit, "frozen": frozen})

    if held := [r for r in rows if r.endswith(".H")]:
        opened(ROOT, held, "make rows" if args.all else f"make row ROW={args.row}")
    print(f"{len(specs)} runs in the lab, {len(static)} without it")
    return carry_out([*specs, *static], play, keep, lambda: os.path.lexists(RUN / "STOP"))


if __name__ == "__main__":
    sys.exit(main())
