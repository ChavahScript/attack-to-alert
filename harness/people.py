"""Benign traffic, inside the container `harness`.

    python -m harness.people row --run R --seed 11                until `people.stop` is there
    python -m harness.people hour --seed 101 --hour 3             one hour of a lab day

On a lab day a run is one hour long, so that 2,000 requests a run is no limit for a normal day.
"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path

import psycopg
import yaml

from harness.benign import Crowd, Task, day_schedule, play, row_schedule
from harness.gate import refuse_unless_signed
from harness.ids import choose
from harness.lab import GuardedLab, run_folder
from payables import config
from roe.client import KEY_FILE, Client
from roe.load import load_scope

PLAN = Path(__file__).resolve().parents[1] / "scenarios" / "benign-row.yaml"
ROW_SECONDS = 3600
DAY_SECONDS = 8 * 3600


def hour_of(tasks: list[Task], hour: int) -> list[Task]:
    start = hour * 3600
    return [Task(t.at - start, t.person, t.activity) for t in tasks if start <= t.at < start + 3600]


def vendor_ids(seed: int) -> dict[str, list[str]]:
    with psycopg.connect(
        config.database_dsn("harness_ro"), autocommit=True, connect_timeout=5
    ) as conn:
        ids = choose(conn, seed)
        for tenant in ("t1", "t2", "t3"):
            rows = conn.execute(
                "SELECT id FROM vendor WHERE tenant = %s ORDER BY id", (tenant,)
            ).fetchall()
            ids[f"vendor_{tenant}"] = [r[0] for r in rows]
    return ids


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m harness.people")
    parser.add_argument("kind", choices=("row", "hour"))
    parser.add_argument("--run", default="")
    parser.add_argument("--seed", type=int, required=True)
    parser.add_argument("--hour", type=int, default=0)
    args = parser.parse_args(argv)
    refuse_unless_signed("HEALTH")
    if args.kind == "row":
        run = args.run
        plan = yaml.safe_load(PLAN.read_text(encoding="utf-8"))
        tasks = row_schedule(args.seed, ROW_SECONDS, plan)
    else:
        run = f"day-{args.seed}-h{args.hour}"
        tasks = hour_of(day_schedule(args.seed, DAY_SECONDS), args.hour)
    folder = run_folder(run)
    folder.mkdir(parents=True, exist_ok=True)
    client = Client(load_scope(), run, KEY_FILE.read_bytes())
    lab = GuardedLab(client, "HEALTH", folder, config.RUN / "log" / "api.log")
    crowd = Crowd(lab, vendor_ids(args.seed), args.seed)
    play(crowd, lab, tasks, (folder / "people.stop").exists)
    print(f"{run}: {crowd.sent} requests, {crowd.failed} answered with 5xx")
    return 1 if crowd.failed else 0


if __name__ == "__main__":
    sys.exit(main())
