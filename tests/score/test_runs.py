"""Scores of detection runs and of the outside lists: variants are counted (EVALUATION 4)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from tests.support import needs

needs("evalkit/runs.py")

from evalkit import runs  # noqa: E402
from evalkit.evaluate import main  # noqa: E402


def one(name: str, seed: int, hit: float | None = 4.0, **changes: Any) -> dict[str, Any]:
    outside = name if name.startswith("O") else ""
    return {
        "run": f"{name}-{seed}", "kind": "off", "scenario": "S01a" if outside else name,
        "outside": outside, "drawn": not outside, "seed": seed, "alert_s": hit,
        "outcome": "worked",
    } | changes  # fmt: skip


def written(root: Path, made: list[dict[str, Any]]) -> Path:
    for run in made:
        folder = root / "results" / "rows" / run["run"]
        folder.mkdir(parents=True)
        (folder / "run.json").write_text(json.dumps(run))
    return root


def test_five_of_six_attacks_and_not_16_of_18_runs(tmp_path: Path, capsys: Any) -> None:
    made = [one(name, seed) for name in runs.OUTSIDE for seed in (11, 12, 13)]
    made[0]["alert_s"] = made[1]["alert_s"] = None
    assert main(["--set", "outside", "--score"], written(tmp_path, made)) == 0
    out = capsys.readouterr().out
    assert "O1: 1 of 3 runs with a hit, worked in 3" in out
    assert "hit in every run: 5 of 6 variants (43.6 to 97.0); 16 of 18 runs" in out


def test_misses_are_infinite(tmp_path: Path) -> None:
    made = [one(n, s, None if s > 22 else 2.0) for n in runs.OWN for s in runs.OWN_SEEDS]
    last = runs.lines(made, "own")[-1]
    assert last.startswith("hit in every run: 0 of 10 variants (0.0 to")
    assert last.endswith("seconds p50 inf, p90 inf")


def test_twins_table_runs_and_the_other_set_are_left_out(tmp_path: Path) -> None:
    made = [one("S03", 21), one("S03", 22, kind="twin"), one("S03", 11, drawn=False), one("O3", 11)]
    root = written(tmp_path, made)
    assert [r["run"] for r in runs.load(root, "own")] == ["S03-21"]
    assert [r["run"] for r in runs.load(root, "outside")] == ["O3-11"]


def test_an_incomplete_set_has_no_interval() -> None:
    made = [one("S03", seed) for seed in runs.OWN_SEEDS]
    out = runs.lines(made, "own")
    assert out[0] == "S01a: not run"
    assert "1 of 10 variants, set not complete" in out[-1]
    assert runs.lines([], "own")[-1] == "nothing was run"


def test_a_seed_that_was_run_twice_is_refused() -> None:
    with pytest.raises(ValueError, match="twice"):
        runs.lines([one("S03", 21), one("S03", 21, run="again")], "own")
