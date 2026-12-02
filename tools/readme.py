"""`make readme`: the results block of README.md, from `results/` and from nothing else (T7.05).

    python -m tools.readme            writes the block between its two markers
    python -m tools.readme --check    exit code 1 if the block is not what the results give

A number stands beside the command that made it. What has no results file is `[X]`.
"""

from __future__ import annotations

import argparse
import csv
import json
import re
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
BEGIN, END = "<!-- results: made by `make readme` -->", "<!-- end of results -->"
OPEN = "[X]"


def load(root: Path, name: str) -> Any:
    path = root / "results" / name
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else None


def table(root: Path, name: str) -> list[dict[str, str]]:
    path = root / "results" / name
    if not path.exists():
        return []
    with path.open(encoding="utf-8", newline="") as file:
        return list(csv.DictReader(file))


def authorization(root: Path) -> str:
    made = load(root, "measured.json")
    if made is None:
        return OPEN
    a = made["authorization"]
    return f"{a['cases']:,} cases, {a['mismatches']} mismatches, {a['allowed']} allowed"


def counted(root: Path, *names: str) -> str:
    made = load(root, "measured.json")
    if made is None:
        return OPEN
    parts = [made[n] for n in names]
    return ", ".join(f"{p['passed']} of {p['passed'] + p['failed'] + p['skipped']}" for p in parts)


def killed(root: Path, prefix: str) -> str:
    """Patches all of whose named killers died."""
    lines = [x for x in table(root, "kill-matrix.csv") if x["patch"].startswith(prefix)]
    if not lines:
        return OPEN
    patches = {x["patch"] for x in lines}
    dead = {x["patch"] for x in lines if x["named"] == "yes" and x["result"] == "died"}
    return f"{len(dead)} of {len(patches)}"


def mutants(root: Path) -> str:
    path = root / "results" / "mutants.md"
    found = path.exists() and re.search(
        r"(\d+) mutants, (\d+) killed, (\d+) survived, of which (\d+) are explained",
        path.read_text(encoding="utf-8"),
    )
    return (
        f"{found[2]} of {found[1]}; {found[4]} of {found[3]} survivors explained" if found else OPEN
    )


def oracle(root: Path) -> str:
    made = load(root, "engine-oracle.json")
    if made is None:
        return OPEN
    t = made["total"]
    return (
        f"{t['differences']} differences in {t['streams']:,} streams, {t['firing points']:,} points"
    )


def late(root: Path) -> str:
    made = load(root, "engine-diff.json")
    if made is None:
        return OPEN
    rows = [v for k, v in made["delivery"].items() if k.startswith("15 percent late")]
    matches = sum(r["matches"] for r in rows)

    def cell(name: str) -> str:
        return f"{sum(r[name][0] for r in rows)}, {sum(r[name][1] for r in rows)}"

    return (
        f"of {matches:,} matches: engine {cell('engine')}; before backfill"
        f" {cell('engine before backfill')}; time bins {cell('BL1 time bins')};"
        f" RSigma {made['versions']['RSigma']} {cell('BL2 RSigma')}"
    )


def in_order(root: Path) -> str:
    made = load(root, "engine-diff.json")
    if made is None:
        return OPEN
    rows = made["in_order"].values()
    streams = sum(r["streams"] for r in rows)
    return (
        f"{sum(r['RSigma: differences'] for r in rows)} and"
        f" {sum(r['SQLite: other differences'] for r in rows)} in {streams:,} streams;"
        f" {sum(r['SQLite: differences in a group with a tie'] for r in rows)} of SQLite on equal"
        " times"
    )


def scanners(root: Path) -> str:
    lines = [x for x in table(root, "scanners.csv") if x["weakness"].startswith("W")]
    clean = [x for x in table(root, "scanners.csv") if x["weakness"].startswith("findings")]
    if not lines or not clean:
        return OPEN
    right = sum(x["semgrep_own"] == "right reason" for x in lines)
    return (
        f"{right} of {len(lines)} for the right reason, {clean[0]['semgrep_own']} on clean `main`"
    )


def rehearsal(root: Path) -> str:
    lines = table(root, "rehearsal.csv")
    if not lines:
        return OPEN
    same = sum(x["as_expected"] == "yes" for x in lines)
    return f"{same} of {len(lines)} rows as `weak/meta.yaml` expects"


def kubernetes(root: Path) -> str:
    made = load(root, "k8s_smoke.json")
    if made is None:
        return OPEN
    return f"{made['passed']} of {made['of']} checks, Kubernetes {made['cluster']['kubelet']}"


def rows(root: Path) -> list[tuple[str, str, str, str]]:
    """Result, own, held out, command. The rows below the line need the lab."""
    quick = "`make rows QUICK=1`, `make table QUICK=1`"
    return [
        ("Authorization against a second table", authorization(root), "", "`make measure` (T2.02)"),
        ("Planted weaknesses W01 to W15 killed by their named test", killed(root, "W"), OPEN,
         "`make kill-matrix`"),
        ("Planted breaks of the evidence EB1 to EB3 killed", killed(root, "EB"), "",
         "`make kill-matrix`"),
        ("Generated mutants of the authorization killed", mutants(root), "", "`make mutants`"),
        ("Guard rows as specified", counted(root, "guard rows"), "", "`make measure` (T0.01)"),
        ("Forged tokens refused", counted(root, "forged tokens refused"), "",
         "`make measure` (T1.12)"),
        ("Engine against its oracle, four ways of delivery", oracle(root), "",
         "`make engine-oracle`"),
        ("Differences of RSigma and of pySigma's SQLite backend, streams in order",
         in_order(root), "", "`make engine-diff`"),
        ("Missed, false, when 15 percent of events come 60 to 300 s late", late(root), "",
         "`make engine-diff`"),
        ("Planted mutants of the engine, of the status function, killed",
         counted(root, "engine mutants killed", "status mutants killed"), "",
         "`make measure` (T4.20, T6.03)"),
        ("Own patch rows whose checks turn red, in process",
         counted(root, "own patch rows that turn red"), "", "`make measure`"),
        ("What the six own Semgrep rules find of W01 to W15", scanners(root), OPEN,
         "`uv run python -m tools.scanner_compare`"),
        ("Whole runs in one process, no lab", rehearsal(root), "", "`make rehearse`"),
        ("Smoke checks of the fixed build in a kind cluster, installed from the Helm chart",
         kubernetes(root), "", "`make kind-smoke`"),
        ("Rows where the attack worked", f"{OPEN} of 16", f"{OPEN} of 8", quick),
        ("Rows with a correct alert", f"{OPEN} of 16", f"{OPEN} of 8", quick),
        ("Rows where the evidence turned red", f"{OPEN} of 18", f"{OPEN} of 9", quick),
        ("Machine seconds from alert to the first request refused as revoked", OPEN, OPEN, quick),
        ("Attacks with a correct alert in every run, at 2 alerts a lab day",
         f"{OPEN} of 10 ({OPEN} of 100 runs)", f"{OPEN} of 6 ({OPEN} of 18 runs)",
         "`make eval SET=own`, `make eval SET=outside SCORE=1`"),
        ("False alert episodes on two test days", OPEN, "", "`make lab-day SEED=102`"),
        ("Policy statements enforced by a passing check", OPEN, "", "`make trace`"),
        ("Audit write, added milliseconds p50, p95", OPEN, "", "`make bench-audit`"),
    ]  # fmt: skip


def block(root: Path) -> str:
    made = load(root, "measured.json")
    out = ["| Result | Own | Held out (written separately, hash first) | Command |",
           "|---|---|---|---|"]  # fmt: skip
    out += ["| " + " | ".join(row) + " |" for row in rows(root)]
    commit = made["commit"][:12] if made else OPEN
    out += ["", f"Counted at commit {commit}; the commits of the other files of `results/` are in"
            f" LOG.md. Seeds per row: {OPEN}. Lab: not started."]  # fmt: skip
    return "\n".join(out)


def replaced(text: str, made: str) -> str:
    before, middle, rest = text.partition(BEGIN)
    _, end, after = rest.partition(END)
    if not middle or not end:
        raise ValueError("README.md has no results block")
    return f"{before}{BEGIN}\n\n{made}\n\n{END}{after}"


def main(argv: Sequence[str] | None = None, root: Path = ROOT) -> int:
    parser = argparse.ArgumentParser(prog="python -m tools.readme", description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args(argv)
    path = root / "README.md"
    text = path.read_text(encoding="utf-8")
    made = replaced(text, block(root))
    if args.check:
        if made != text:
            print("README.md: the results block is not what results/ gives", file=sys.stderr)
        return int(made != text)
    path.write_text(made, encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
