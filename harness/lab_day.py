"""`make lab-day SEED=101`: 8 hours of benign traffic on the fixed build (DETECTION 9).

Started by the owner. Real time: compressing it would change every rate. A gap of more than 5 s in
the recorded ticks makes the day void (the machine slept), and it is run again with the same seed.
"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Mapping, Sequence
from typing import Any

from harness.gate import refuse_unless_owner
from harness.host import ROOT, Host, HostError, python
from harness.run import save
from harness.scan import tick_gaps

HOURS = 8
SEEDS = (101, 102, 103)
RESULTS = ROOT / "results" / "days"


def day(host: Host, seed: int) -> dict[str, Any]:
    host.script("lab_up.sh")
    try:
        codes = []
        for hour in range(HOURS):
            process = host.start(
                "harness",
                *python("harness.people", "hour", "--seed", str(seed), "--hour", str(hour)),
            )
            if hour == HOURS // 2:
                _planned_restart(host)
            codes.append(process.wait())
        gaps = tick_gaps(host.lines("ticks.jsonl"))
        alerts = host.lines("alerts/alerts.jsonl")
        return {
            "run": f"day-{seed}", "seed": seed, "hours": codes, "tick_gaps": gaps,
            "void": bool(gaps) or any(codes), "alerts": alerts,
        }  # fmt: skip
    finally:
        host.script("lab_down.sh")


def _planned_restart(host: Host) -> None:
    host.wait(600)
    host.inside("harness", *python("roe.client", "--run", "day-restart", "--action", "HEALTH"))
    host.compose("stop", "respond")
    host.wait(20)
    host.compose("start", "respond")


def summary(result: Mapping[str, Any]) -> str:
    opened = [a for a in result["alerts"] if a["change"] == "OPEN"]
    state = "VOID" if result["void"] else "complete"
    return f"{result['run']}: {state}, {len(opened)} alerts opened"


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m harness.lab_day", description=__doc__)
    parser.add_argument("--seed", type=int, choices=SEEDS, required=True)
    args = parser.parse_args(argv)
    refuse_unless_owner("HEALTH")
    try:
        result = day(Host(), args.seed)
    except HostError as error:
        print(error, file=sys.stderr)
        return error.code
    save(result, RESULTS)
    print(summary(result))
    return 1 if result["void"] else 0


if __name__ == "__main__":
    sys.exit(main())
