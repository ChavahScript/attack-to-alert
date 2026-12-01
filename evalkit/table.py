"""`make table [QUICK=1]`: the one table, from `results/` and from nothing else (SPEC 11.4, 11.7).

    python -m evalkit.table              results/rows.csv, three seeds per row
    python -m evalkit.table --quick      results/quick/rows.csv, one seed per row

Prints Markdown and writes it beside the results. A quick table has counts and single values only:
no interval, no percentage, no median and no test statistic. Results that mix quick and full runs,
or a quick run with another seed than 11, are refused with exit code 65.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import sys
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from math import inf
from pathlib import Path
from typing import Any

import yaml

from evalkit.score import pair, percentile, wilson

ROOT = Path(__file__).resolve().parents[1]
SEEDS = {"quick": (11,), "full": (11, 12, 13)}
OFF, TWIN = "off", "twin"
KINDS = ("static", "behaviour", "live", "inventory")
CLASSES = ("F1", "F2", "F3", "F4", "F5")
PAIR = "PAIR1"
NOT_RUN, VOID, CLEAN, NA = "not run", "VOID", "clean", "n/a"
HEADING = {
    "quick": "Quick table: one seed per row",
    "full": "The control-off table: three seeds per row",
}
NOTES = {
    "quick": (
        "One seed per row (seed 11) and one twin. Counts only: one run does not show how a row "
        "varies. Contain is machine time: the harness approves at once."
    ),
    "full": (
        "Three seeds per row. Times are medians, a miss is infinite. Intervals are Wilson, 95 "
        "percent, over rows; the rows were chosen and not drawn. Contain is machine time: the "
        "harness approves at once."
    ),
}


class Mixed(ValueError):
    """Results that may not stand in one table. Exit code 65."""


@dataclass(frozen=True)
class RowFile:
    """One line of gov/failure_modes.yaml: what a row is, not what came out."""

    id: str
    control: str
    cls: str
    held_out: bool
    attack: str  # "" for a row without an attack
    expected: str


@dataclass(frozen=True)
class Line:
    """One line of the table."""

    row: RowFile
    status: str  # clean, VOID or not run
    cells: tuple[str, ...]
    worked: bool = False
    alerted: bool = False
    contained: bool = False
    red: frozenset[str] = frozenset()
    looked: frozenset[str] = frozenset()  # kinds that had a check
    reasons: tuple[str, ...] = ()

    @property
    def counts(self) -> bool:
        return self.status == CLEAN


COLUMNS = (
    "Row", "Class", "Set", "Attack", "Tenants, rows", "Alert", "Seconds", "Wrong alerts",
    "Evidence red", "Checks until red", "Contain, s", "Twin", "Expected to notice (written before)",
)  # fmt: skip


def rows_of(root: Path) -> list[RowFile]:
    """27 rows in the order of CONTROLS section 8, and the pair."""
    modes = yaml.safe_load((root / "gov" / "failure_modes.yaml").read_text(encoding="utf-8"))
    meta = yaml.safe_load((root / "weak" / "meta.yaml").read_text(encoding="utf-8"))["rows"]
    out = []
    for entry in [*modes["rows"], *modes["pair"]]:
        expect = meta.get(entry["id"], {}).get("expect")
        out.append(
            RowFile(
                entry["id"], entry.get("control", "none"), entry.get("class", ""),
                entry.get("set") == "heldout", entry["attack"] or "", _expected(expect),
            )
        )  # fmt: skip
    return out


def _expected(expect: Mapping[str, Any] | None) -> str:
    if expect is None:
        return NA
    alert = expect["alert"]
    rules = " or ".join(alert) if isinstance(alert, list) else alert
    return f"{expect['attack']}; {rules or 'no rule'}; {expect['first']}"


def read(path: Path) -> list[dict[str, Any]]:
    """The runs, typed. A cell that cannot be read is an error and not a blank."""
    with path.open(encoding="utf-8", newline="") as file:
        return [_typed(line) for line in csv.DictReader(file)]


def _typed(line: Mapping[str, str]) -> dict[str, Any]:
    def number(name: str) -> float | None:
        return float(line[name]) if line[name] else None

    return {
        **line,
        "seed": int(line["seed"]),
        "tenants": int(line["tenants"] or 0),
        "rows": int(line["rows"] or 0),
        "wrong_alerts": int(line["wrong_alerts"] or 0),
        "alert_s": number("alert_s"),
        "contain_s": number("contain_s"),
        "evidence": json.loads(line["evidence"]) if line["evidence"] else None,
    }


def check(runs: Sequence[Mapping[str, Any]], mode: str) -> None:
    """One kind of runs, with its seeds, each made again at most once and only if it failed."""
    if modes := {str(r["mode"]) for r in runs} - {mode}:
        raise Mixed(f"runs of another kind in the file: {', '.join(sorted(modes))}")
    seeds = SEEDS[mode]
    if strange := sorted({r["seed"] for r in runs} - set(seeds)):
        raise Mixed(f"a run with seed {strange[0]}: {mode} runs have {seeds}")
    groups: dict[tuple[Any, ...], list[Mapping[str, Any]]] = {}
    for run in runs:
        key = (run["row"] if run["kind"] == OFF else "", run["kind"], run["scenario"], run["seed"])
        groups.setdefault(key, []).append(run)
    for key, made in groups.items():
        again = made[:-1]
        if len(made) > 2 or any(r["outcome"] != "failed" for r in again):
            raise Mixed(f"{' '.join(str(k) for k in key if k)}: run more often than allowed")


def latest(runs: Iterable[Mapping[str, Any]]) -> list[Mapping[str, Any]]:
    """The run that counts: the repeated one after a technical failure."""
    last = {(r["row"] if r["kind"] == OFF else "", r["kind"], r["scenario"], r["seed"]): r
            for r in runs}  # fmt: skip
    return list(last.values())


def lines(runs: Sequence[Mapping[str, Any]], rows: Sequence[RowFile], mode: str) -> list[Line]:
    check(runs, mode)
    used = latest(runs)
    off = [r for r in used if r["kind"] == OFF]
    twins = [r for r in used if r["kind"] == TWIN]
    paired = {p["row"]: p for p in pair([r for r in off if r["scenario"] != "none"], twins)}
    out = []
    for row in rows:
        mine = sorted((r for r in off if r["row"] == row.id), key=lambda r: r["seed"])
        if not mine:
            blank = (NA,) * 5 if not row.attack else ("[X]",) * 5
            cells = (*_names(row), *blank, "[X]", "[X]", NA if not row.attack else "[X]", NOT_RUN,
                     row.expected)  # fmt: skip
            out.append(Line(row, NOT_RUN, cells))
        elif row.attack:
            out.append(_attacked(row, mine, paired[row.id], mode))
        else:
            out.append(_checked(row, mine, twins))
    return out


def _names(row: RowFile) -> tuple[str, str, str]:
    return row.id, row.cls, "held out" if row.held_out else "own"


def _evidence(row: RowFile, runs: Sequence[Mapping[str, Any]]) -> tuple[set[str], set[str], str]:
    """Red kinds, kinds that had a check, and the status after the checks, over all runs."""
    red, looked, states = set(), set(), set()
    for run in runs:
        for name, found in (run["evidence"] or {}).items():
            if row.control in (name, "none"):
                red |= set(found["red"])
                looked |= set(found["kinds"]) | {"inventory"}
                states.add(found["status"])
    return red, looked, " and ".join(sorted(states))


def _red_cells(row: RowFile, runs: Sequence[Mapping[str, Any]]) -> tuple[str, str]:
    red, looked, state = _evidence(row, runs)
    if not looked:
        return "[X]", "[X]"
    named = ", ".join(k for k in KINDS if k in red)
    return (f"{named} ({state})" if red else f"none ({state})"), "1" if red else "never"


def _seconds(value: float) -> str:
    return "infinite" if value == inf else f"{value:.1f}"


def _attacked(
    row: RowFile, runs: Sequence[Mapping[str, Any]], made: Mapping[str, Any], mode: str
) -> Line:
    n = len(SEEDS[mode])
    reasons = list(made["reasons"])
    if len(runs) < n:
        reasons.append(f"{len(runs)} of {n} runs")
    reasons += [f"seed {r['seed']}: {r['error']}" for r in runs if r["error"]]
    if any(r["undo_clean"] == "False" for r in runs):
        reasons.append("the undo left something behind")
    contain = _contain(runs)
    evidence, until = _red_cells(row, runs)
    rules = f" ({', '.join(made['rules'])})" if made["rules"] else ""
    cells = (
        *_names(row), f"{made['attack']} ({made['worked']} of {n})",
        f"{made['tenants']}, {made['rows']}", f"{made['alerts']} of {n}{rules}",
        _seconds(made["alert_s"]), str(made["wrong_alerts"]), evidence, until, contain,
        VOID if reasons else CLEAN, row.expected,
    )  # fmt: skip
    red, looked, _ = _evidence(row, runs)
    return Line(
        row, VOID if reasons else CLEAN, cells, made["worked"] > 0, made["alerts"] == n,
        all(r["contain_s"] is not None for r in runs), frozenset(red), frozenset(looked),
        tuple(dict.fromkeys(reasons)),
    )  # fmt: skip


def _contain(runs: Sequence[Mapping[str, Any]]) -> str:
    values = [inf if r["contain_s"] is None else r["contain_s"] for r in runs]
    middle = percentile(values, 50)
    if middle < inf:
        return f"{middle:.1f}"
    return " and ".join(sorted({r["contain"] for r in runs if r["contain_s"] is None}))


def _checked(
    row: RowFile, runs: Sequence[Mapping[str, Any]], twins: Sequence[Mapping[str, Any]]
) -> Line:
    """A row without an attack: only what the evidence did."""
    mine = [t for t in twins if t["scenario"] == "none" and t["control"] == row.control]
    states = {(t["evidence"] or {}).get(row.control, {}).get("status") for t in mine}
    reasons = [] if states == {"PASSING"} else [
        "the twin is missing" if not mine else "the evidence of the twin is not PASSING"
    ]  # fmt: skip
    reasons += [r["error"] for r in runs if r["error"]]
    evidence, until = _red_cells(row, runs)
    status = VOID if reasons else CLEAN
    cells = (*_names(row), *(NA,) * 5, evidence, until, NA, status, row.expected)
    red, looked, _ = _evidence(row, runs)
    return Line(row, status, cells, red=frozenset(red), looked=frozenset(looked),
                reasons=tuple(reasons))  # fmt: skip


def totals(made: Sequence[Line], mode: str) -> list[tuple[str, ...]]:
    """Own and held out apart, always. A VOID row is in no count; PAIR1 neither."""
    out: list[tuple[str, ...]] = []
    for held_out in (False, True):
        mine = [x for x in made if x.row.held_out is held_out and x.row.id != PAIR]
        good = [x for x in mine if x.counts]
        attacked = [x for x in good if x.row.attack]
        hit = sum(x.alerted for x in attacked)
        out.append(
            (
                "held out" if held_out else "own",
                f"{len(good)} of {len(mine)}, {len(attacked)} with an attack",
                _share(sum(x.worked for x in attacked), len(attacked), mode),
                _share(hit, len(attacked), mode),
                _share(sum(bool(x.red) for x in good), len(good), mode),
                _share(sum(x.contained for x in attacked), len(attacked), mode),
                str(sum(x.status == VOID for x in mine)),
                str(sum(x.status == NOT_RUN for x in mine)),
            )
        )
    return out


def _share(k: int, n: int, mode: str) -> str:
    if n == 0:
        return "[X]"
    interval = wilson(k, n) if mode == "full" else None
    return f"{k} of {n}" + (f" ({interval[0]} to {interval[1]})" if interval else "")


def assured(made: Sequence[Line], mode: str) -> list[tuple[str, ...]]:
    """Rows on which a kind of evidence stayed green, over rows where it had a check."""
    out = []
    for kind in KINDS:
        cells = [kind]
        for held_out in (False, True):
            mine = [
                x for x in made
                if x.counts and x.row.id != PAIR and x.row.held_out is held_out and kind in x.looked
            ]  # fmt: skip
            cells.append(_share(sum(kind not in x.red for x in mine), len(mine), mode))
            for cls in CLASSES:
                some = [x for x in mine if x.row.cls == cls]
                cells.append(_share(sum(kind not in x.red for x in some), len(some), "quick"))
        out.append(tuple(cells))
    return out


def _table(head: Sequence[str], body: Iterable[Sequence[str]]) -> list[str]:
    out = ["| " + " | ".join(head) + " |", "|" + "---|" * len(head)]
    return out + ["| " + " | ".join(str(c).replace("|", "\\|") for c in row) + " |" for row in body]


def budget_hash(root: Path = ROOT) -> str:
    return hashlib.sha256((root / "evalkit" / "budget.yaml").read_bytes()).hexdigest()[:12]


def markdown(made: Sequence[Line], runs: Sequence[Mapping[str, Any]], mode: str, name: str) -> str:
    commits = sorted({str(r["commit"])[:12] for r in runs})
    frozen = sorted({str(r["frozen"])[:12] for r in runs})
    out = [
        f"# {HEADING[mode]}", "",
        f"Made by `make table{' QUICK=1' if mode == 'quick' else ''}` from `{name}`: {len(runs)}"
        f" runs, commit {', '.join(commits) or 'none'}, rules and engine"
        f" {', '.join(frozen) or 'none'}, budget {budget_hash()}. {NOTES[mode]}", "",
    ]  # fmt: skip
    out += [*_table(COLUMNS, [x.cells for x in made]), ""]
    head = ("Total", "Rows that count", "Attack worked", "Alert in every run of the row",
            "Evidence red", "Contained", "VOID", "Not run")  # fmt: skip
    if mode == "quick":
        head = (*head[:3], "Alert in the one run of the row", *head[4:])
    out += [*_table(head, totals(made, mode)), ""]
    out += ["Evidence that stayed green, over rows where that kind has a check:", ""]
    split = [f"{s} {c}" for s in ("own", "held out") for c in ("", *CLASSES)]
    out += [*_table(("Kind", *(s.strip() for s in split)), assured(made, mode)), ""]
    void = [x for x in made if x.status == VOID]
    out += ["VOID rows are printed above and are in no count.", ""] if void else []
    out += [f"- {x.row.id}: {'; '.join(x.reasons)}" for x in void]
    return "\n".join(out).rstrip() + "\n"


def main(argv: Sequence[str] | None = None, root: Path = ROOT) -> int:
    parser = argparse.ArgumentParser(prog="python -m evalkit.table")
    parser.add_argument("--quick", action="store_true")
    args = parser.parse_args(argv)
    mode = "quick" if args.quick else "full"
    folder = root / "results" / "quick" if args.quick else root / "results"
    path = folder / "rows.csv"
    try:
        runs = read(path) if path.exists() else []
        made = lines(runs, rows_of(root), mode)
    except (Mixed, KeyError, ValueError) as error:
        print(f"{path}: {error}", file=sys.stderr)
        return 65
    if not runs:
        print(f"{path} does not exist: nothing was run", file=sys.stderr)
        return 65
    text = markdown(made, runs, mode, path.relative_to(root).as_posix())
    (folder / "table.md").write_text(text, encoding="utf-8")
    print(text, end="")
    return 0


if __name__ == "__main__":
    sys.exit(main())
