"""`make rehearse`: the runs of the own rows in one process, before anybody starts a lab.

    python -m tools.rehearse [--only C01.F1,C03.F2] [--out results/rehearsal.csv] [--jobs 3]

For each row: a copy of the committed tree in a temporary folder, the row's patches, and
`tests/scenarios/test_rehearsal.py` in it, in process on databases that are dropped again. A plugin
keeps every Python socket from binding or connecting. DR1 is a scratch role, DR2 a collector that is
not asked. The copy is deleted. What comes out is compared with what weak/meta.yaml expects.

It shows whether the parts fit together. It is not the table: no lab was started, nothing was
measured against a clock, and the checks of the controls are not run here.
Exit codes: 0 every row ran, 1 one did not, 2 wrong arguments, 69 no database.
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import subprocess
import sys
import tempfile
from collections.abc import Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from harness.host import read_meta
from migrations.apply import open_cluster
from tools.kill_matrix import ROOT, apply, environment, export

OUT = ROOT / "results" / "rehearsal.csv"
COLUMNS = (
    "row", "expected_attack", "attack", "expected_rules", "rules_opened", "wrong_alerts",
    "expected_contain", "contain", "as_expected", "commit",
)  # fmt: skip
TEST = "tests/scenarios/test_rehearsal.py::test_the_row"


def rehearse(row: str, build: Sequence[str], commit: str) -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="a2a-rehearse-") as folder:
        tree = Path(folder).resolve() / "tree"
        tree.mkdir()
        export(commit, tree)
        for name in build:
            apply(ROOT / "weak" / f"{name}.patch", tree)
        out = Path(folder) / "out.json"
        env = environment(tree) | {"A2A_REHEARSE": row, "A2A_REHEARSE_OUT": str(out)}
        done = subprocess.run(
            [sys.executable, "-m", "pytest", "-q", "-p", "tools.no_listen", "-p",
             "no:cacheprovider", "-m", "db", TEST],
            cwd=tree, env=env, capture_output=True, text=True, timeout=900, check=False,
        )  # fmt: skip
        if done.returncode or not out.exists():
            return {"problem": done.stdout[-1500:]}
        return dict(json.loads(out.read_text(encoding="utf-8")))


def line(
    row: str, expect: Mapping[str, Any], got: Mapping[str, Any], commit: str
) -> dict[str, Any]:
    """What was expected beside what came out. Nothing is judged but equality."""
    blocked = f"blocked by {got['blocked_by']}"
    attack = got["outcome"] if got["outcome"] != "blocked" else blocked
    rules = sorted(set(got["opened"]))
    contain = "contained" if got["contain_s"] is not None else got["contain"]
    same = (attack, set(rules), contain) == (
        expect["attack"], set(expect["alert"]), expect["contain"],
    )  # fmt: skip
    return {
        "row": row, "expected_attack": expect["attack"], "attack": attack,
        "expected_rules": " ".join(expect["alert"]), "rules_opened": " ".join(rules),
        "wrong_alerts": got["wrong_alerts"], "expected_contain": expect["contain"],
        "contain": contain, "as_expected": "yes" if same else "no", "commit": commit[:12],
    }  # fmt: skip


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m tools.rehearse", description=__doc__)
    parser.add_argument("--only", default="", help="rows, joined by commas")
    parser.add_argument("--out", type=Path, default=OUT)
    parser.add_argument("--jobs", type=int, default=3)
    args = parser.parse_args(argv)
    rows = {r: e for r, e in read_meta()["rows"].items() if e["scenario"] != "none"}
    wanted = [x for x in args.only.split(",") if x]
    if unknown := sorted(set(wanted) - set(rows)):
        print(f"no such row: {', '.join(unknown)}", file=sys.stderr)
        return 2
    if open_cluster() is None:
        print("no database: make dev-up, or set A2A_ADMIN_DSN", file=sys.stderr)
        return 69
    commit = subprocess.run(
        ["git", "-C", str(ROOT), "rev-parse", "HEAD"], check=True, capture_output=True, text=True
    ).stdout.strip()
    names = wanted or list(rows)
    with ThreadPoolExecutor(max(1, min(args.jobs, os.cpu_count() or 1))) as pool:
        made = list(pool.map(lambda r: rehearse(r, rows[r]["build"], commit), names))
    lines, broken = [], 0
    for row, got in zip(names, made, strict=True):
        if "problem" in got:
            broken += 1
            print(f"{row}: did not run\n{got['problem']}", file=sys.stderr)
            continue
        lines.append(line(row, rows[row]["expect"], got, commit))
        error = f", error: {got['error']}" if got["error"] else ""
        shown = lines[-1]
        print(
            f"{row:7} {shown['attack']:18} rules {shown['rules_opened'] or '-':12} "
            f"contain {shown['contain']:14} as expected: {shown['as_expected']}{error}"
        )
    args.out.parent.mkdir(parents=True, exist_ok=True)
    with args.out.open("w", encoding="utf-8", newline="") as file:
        out = csv.DictWriter(file, COLUMNS, lineterminator="\n")
        out.writeheader()
        out.writerows(lines)
    same = sum(x["as_expected"] == "yes" for x in lines)
    print(f"{len(lines)} of {len(names)} rows ran in one process, {same} as weak/meta.yaml expects")
    return 1 if broken else 0


if __name__ == "__main__":
    sys.exit(main())
