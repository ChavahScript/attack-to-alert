"""One phase of a run, inside a harness container.

    python -m harness.attack --attack S01a --phase attack --run R --seed 11 [--drawn]

Started by `harness/run.py`. Writes `lab/run/runs/<run>/record.json`, which later phases of the same
run continue. The outcome is not decided here: the witness reads the database for that.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from dataclasses import asdict
from pathlib import Path
from typing import Any

from harness.gate import refuse_unless_signed
from harness.ids import read_ids
from harness.lab import GuardedLab, run_folder
from payables import config
from roe.client import KEY_FILE, Client, Refused
from roe.load import load_scope
from scenarios.model import draw, load, new_marker, split_attack
from scenarios.outside import GOALS, parse
from scenarios.outside import play as play_list
from scenarios.steps import phase
from scenarios.steps.base import Attack, Context, Lab, Request, StepFailed


def new_record(run: str, attack: str, seed: int, drawn: bool) -> dict[str, Any]:
    scenario = load(split_attack(attack)[0])
    return {
        "run": run,
        "attack": attack,
        "seed": seed,
        "marker": new_marker(),
        "knobs": draw(scenario, seed, table_row=not drawn),
        "requests": [],
        "extra": {},
        "completed": False,
        "error": "",
    }


def play(
    lab: Lab,
    record: dict[str, Any],
    name: str,
    ids: dict[str, list[str]],
    save: Any,
    step: Attack | None = None,
) -> None:
    """Run one phase and keep the record current, so that a run can be judged while it goes on."""

    def note(request: Request) -> None:
        record["requests"].append(asdict(request))
        save(record)

    ctx = Context(
        run=record["run"],
        seed=record["seed"],
        marker=record["marker"],
        knobs=record["knobs"],
        ids=ids,
        extra=record["extra"],
        note=note,
    )
    # A phase that does not end leaves the run incomplete.
    record["completed"] = False
    try:
        (step or phase(record["attack"], name).step)(lab, ctx)
        record["completed"] = True
    except (StepFailed, Refused, OSError, RuntimeError, ValueError, KeyError, IndexError) as error:
        record["error"] = f"{name}: {type(error).__name__}: {error}"[:300]
    save(record)


def saver(path: Path) -> Any:
    def save(record: dict[str, Any]) -> None:
        part = path.with_suffix(".part")
        part.write_text(json.dumps(record), encoding="utf-8")
        part.replace(path)

    return save


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m harness.attack")
    parser.add_argument("--attack", required=True)
    parser.add_argument("--phase", required=True)
    parser.add_argument("--run", required=True)
    parser.add_argument("--seed", type=int, required=True)
    parser.add_argument("--outside", choices=tuple(GOALS), help="the list in place of the phase")
    parser.add_argument("--drawn", action="store_true", help="knobs from the seed (detection runs)")
    args = parser.parse_args(argv)
    scenario = split_attack(args.attack)[0]
    action = "HEALTH" if args.phase.startswith("twin") else scenario
    refuse_unless_signed(action)
    folder = run_folder(args.run)
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / "record.json"
    if path.exists():
        record = json.loads(path.read_text(encoding="utf-8"))
    else:
        record = new_record(args.run, args.attack, args.seed, args.drawn)
    client = Client(load_scope(), args.run, KEY_FILE.read_bytes())
    lab = GuardedLab(client, action, folder, config.RUN / "log" / "api.log")
    if record["error"]:
        print(record["error"], file=sys.stderr)
        return 1
    save = saver(path)
    save(record)
    if args.phase != "open":  # "open" only makes the record, so that the witness has a marker
        step = None
        if args.outside and args.phase == GOALS[args.outside].phase:
            lines = parse((folder / "outside.jsonl").read_text(encoding="utf-8"))

            def step(lab: Lab, ctx: Context) -> None:
                play_list(lines, lab, ctx, args.outside)

        play(lab, record, args.phase, read_ids(args.seed), save, step)
    return 1 if record["error"] else 0


if __name__ == "__main__":
    sys.exit(main())
