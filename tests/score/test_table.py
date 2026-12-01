"""T6.13 and T6.20: the one table and its quick form (SPEC 11.4, 11.7; CONTROLS 8)."""

from __future__ import annotations

import csv
import json
import re
from pathlib import Path
from typing import Any

import pytest

from tests.support import ROOT, needs

needs("evalkit/table.py", "harness/rows.py")

from evalkit import table  # noqa: E402
from harness.rows import COLUMNS  # noqa: E402

ROWS = table.rows_of(ROOT)
PASSING = {"red": [], "status": "PASSING", "kinds": {"behaviour": "pass"}}
RED = {"red": ["behaviour"], "status": "FAILING", "kinds": {"behaviour": "fail"}}


def run(row: Any, seed: int, kind: str = "off", **changes: Any) -> dict[str, Any]:
    attack = row.attack or "none"
    found = {row.control: RED if kind == "off" else PASSING}
    if row.control == "none":
        found = {"C01": found["none"], "C02": found["none"]}
    base = {
        "mode": "full", "commit": "a" * 40, "frozen": "b" * 64, "run": f"{row.id}-{kind}-{seed}",
        "row": row.id, "control": row.control, "kind": kind, "build": "main", "scenario": attack,
        "seed": seed, "outcome": "blocked" if kind == "twin" else "worked",
        "blocked_by": "authz" if kind == "twin" else "none", "tenants": 1, "rows": 3,
        "alert_s": 4.0 + seed, "rule": "R01", "wrong_alerts": 0, "contain": "9.0",
        "contain_s": 9.0, "evidence": json.dumps(found), "undo_clean": "True", "error": "",
    }  # fmt: skip
    if not row.attack:
        base |= {"outcome": "", "alert_s": "", "contain": "n/a", "contain_s": "", "rule": ""}
    return base | changes


def twins(rows: Any, seeds: tuple[int, ...], **changes: Any) -> list[dict[str, Any]]:
    """One twin for each attack and seed, with the checks of all controls that share it."""
    made: dict[tuple[str, int], dict[str, Any]] = {}
    for row in rows:
        for seed in seeds:
            one = made.setdefault((row.attack, seed), run(row, seed, "twin", **changes))
            names = ["C01", "C02"] if row.control == "none" else [row.control]
            one["evidence"] = json.dumps(
                json.loads(one["evidence"]) | dict.fromkeys(names, PASSING)
            )
    return list(made.values())


def every(seeds: tuple[int, ...], **changes: Any) -> list[dict[str, Any]]:
    off = [run(r, s, **changes) for r in ROWS for s in (seeds if r.attack else seeds[:1])]
    return off + twins(ROWS, seeds, **changes)


def written(folder: Path, runs: list[dict[str, Any]], quick: bool) -> Path:
    path = folder / "results" / ("quick" if quick else "") / "rows.csv"
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="") as file:
        out = csv.DictWriter(file, COLUMNS, lineterminator="\n")
        out.writeheader()
        out.writerows(runs)
    return path


@pytest.fixture
def root(tmp_path: Path) -> Path:
    for name in ("gov/failure_modes.yaml", "weak/meta.yaml"):
        (tmp_path / name).parent.mkdir(exist_ok=True)
        (tmp_path / name).write_text((ROOT / name).read_text())
    return tmp_path


def printed(root: Path, runs: list[dict[str, Any]], quick: bool, capsys: Any) -> tuple[int, str]:
    written(root, runs, quick)
    code = table.main(["--quick"] if quick else [], root)
    out = capsys.readouterr()
    return code, out.out + out.err


def line_of(text: str, row: str) -> list[str]:
    found = [x for x in text.splitlines() if x.startswith(f"| {row} |")]
    assert len(found) == 1
    return [c.strip() for c in found[0].split("|")[1:-1]]


def test_t6_13_27_rows_and_the_pair_each_with_a_status(root: Path, capsys: Any) -> None:
    code, text = printed(root, every((11, 12, 13)), False, capsys)
    assert code == 0
    assert len(ROWS) == 28
    assert [r.id for r in ROWS][-1] == "PAIR1"
    for row in ROWS:
        assert line_of(text, row.id)[11] == "clean"
    assert "| own | 18 of 18, 16 with an attack |" in text
    assert "| held out | 9 of 9, 8 with an attack |" in text
    assert (root / "results" / "table.md").read_text() == text


def test_t6_13_a_row_that_was_not_run_says_so(root: Path, capsys: Any) -> None:
    runs = [r for r in every((11, 12, 13)) if r["row"] not in ("C03.F2", "C09.H")]
    code, text = printed(root, runs, False, capsys)
    assert code == 0
    assert line_of(text, "C03.F2")[11] == line_of(text, "C09.H")[11] == "not run"
    assert "[X]" in line_of(text, "C03.F2")[3]
    assert "| own | 17 of 18, 15 with an attack |" in text


def test_t6_13_void_rows_are_printed_and_counted_nowhere(root: Path, capsys: Any) -> None:
    runs = every((11, 12, 13))
    for one in runs:
        if one["row"] == "C03.F1" and one["seed"] == 12 and one["kind"] == "off":
            one |= {"outcome": "failed", "error": "attack: StepFailed"}
    code, text = printed(root, runs, False, capsys)
    assert code == 0
    assert line_of(text, "C03.F1")[11] == "VOID"
    assert "- C03.F1: seed 12: the attack did not run as planned" in text
    own = next(x for x in text.splitlines() if x.startswith("| own |"))
    assert own.startswith("| own | 17 of 18, 15 with an attack | 15 of 15")
    assert own.split("|")[7].strip() == "1"


@pytest.mark.parametrize(
    "change, reason",
    [
        ({"wrong_alerts": 1}, "a wrong alert opened in the twin"),
        ({"outcome": "worked"}, "the twin worked"),
        ({"evidence": json.dumps({"C03": RED})}, "the evidence of the twin is not PASSING"),
    ],
)
def test_t6_13_a_twin_that_is_not_clean_voids_its_rows(
    root: Path, capsys: Any, change: dict[str, Any], reason: str
) -> None:
    runs = every((11, 12, 13))
    next(r for r in runs if r["kind"] == "twin" and r["scenario"] == "S02b").update(change)
    _, text = printed(root, runs, False, capsys)
    assert line_of(text, "C03.F1")[11] == "VOID"
    assert reason in text


def test_t6_13_times_are_medians_and_misses_infinite(root: Path, capsys: Any) -> None:
    runs = every((11, 12, 13))
    for one in runs:
        if one["row"] == "C03.F1" and one["kind"] == "off" and one["seed"] != 11:
            one |= {"alert_s": "", "contain_s": "", "contain": "not contained"}
    _, text = printed(root, runs, False, capsys)
    cells = line_of(text, "C03.F1")
    assert cells[5].startswith("1 of 3")
    assert (cells[6], cells[10]) == ("infinite", "not contained")
    assert line_of(text, "C03.F2")[6] == "16.0"


QUICK = {"mode": "quick"}


def test_t6_20_label_counts_and_nothing_else(root: Path, capsys: Any) -> None:
    code, text = printed(root, every((11,), **QUICK), True, capsys)
    assert code == 0
    assert "one seed per row" in text.splitlines()[0]
    cells = line_of(text, "C03.F2")
    assert (cells[3], cells[5]) == ("worked (1 of 1)", "1 of 1 (R01)")
    low = text.lower()
    for word in ("%", "percent", "median", "interval", "wilson", "mcnemar", "every run", "always",
                 "p50", "p90", "p-value", "p ="):  # fmt: skip
        assert word not in low, word
    assert not re.search(r"\(\d+\.\d to \d+\.\d\)", text)
    assert (root / "results" / "quick" / "table.md").exists()
    assert not (root / "results" / "table.md").exists()


def test_t6_20_a_miss_is_infinite_and_a_blocked_attack_names_its_layer(
    root: Path, capsys: Any
) -> None:
    runs = every((11,), **QUICK)
    one = next(r for r in runs if r["row"] == "C05.F2" and r["kind"] == "off")
    one |= {"outcome": "blocked", "blocked_by": "authz", "alert_s": "", "rule": "",
            "contain": "none", "contain_s": ""}  # fmt: skip
    _, text = printed(root, runs, True, capsys)
    cells = line_of(text, "C05.F2")
    assert cells[3] == "blocked by authz (0 of 1)"
    assert (cells[5], cells[6], cells[10]) == ("0 of 1", "infinite", "none")


def again(row: str, seed: int, outcome: str) -> dict[str, Any]:
    found = next(r for r in ROWS if r.id == row)
    return run(found, seed, outcome=outcome, run=f"{row}-again", **QUICK)


def two_seeds(runs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [*runs, again("C03.F2", 12, "worked")]


def mixed(runs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [runs[0] | {"mode": "full"}, *runs[1:]]


def other_seed(runs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [r | {"seed": 12} if r["row"] == "C03.F2" and r["kind"] == "off" else r for r in runs]


def repeated_with_another_seed(runs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    first = next(r for r in runs if r["row"] == "C03.F2" and r["kind"] == "off")
    first |= {"outcome": "failed", "error": "docker"}
    return [*runs, again("C03.F2", 13, "worked")]


@pytest.mark.parametrize("fault", [two_seeds, mixed, other_seed, repeated_with_another_seed])
def test_t6_20_refused(root: Path, capsys: Any, fault: Any) -> None:
    code, text = printed(root, fault(every((11,), **QUICK)), True, capsys)
    assert code == 65
    assert "|" not in text
    assert not (root / "results" / "quick" / "table.md").exists()


def test_t6_20_a_run_repeated_because_of_its_result_is_refused(root: Path, capsys: Any) -> None:
    runs = every((11,), **QUICK)
    assert printed(root, [*runs, again("C03.F2", 11, "worked")], True, capsys)[0] == 65


def test_t6_20_a_technical_failure_is_repeated_once_with_the_same_seed(
    root: Path, capsys: Any
) -> None:
    runs = every((11,), **QUICK)
    first = next(r for r in runs if r["row"] == "C03.F2" and r["kind"] == "off")
    first |= {"outcome": "failed", "error": "docker"}
    code, text = printed(root, [*runs, again("C03.F2", 11, "worked")], True, capsys)
    assert (code, line_of(text, "C03.F2")[11]) == (0, "clean")
    more = [*runs, again("C03.F2", 11, "failed"), again("C03.F2", 11, "worked")]
    assert printed(root, more, True, capsys)[0] == 65


def test_t6_20_quick_runs_are_no_full_table(root: Path, capsys: Any) -> None:
    assert printed(root, every((11,), **QUICK), False, capsys)[0] == 65
    assert printed(root, every((11, 12, 13)), True, capsys)[0] == 65


def test_nothing_was_run(root: Path, capsys: Any) -> None:
    assert table.main(["--quick"], root) == 65
    assert "nothing was run" in capsys.readouterr().err
