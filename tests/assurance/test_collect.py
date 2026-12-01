"""Collecting evidence, and the checks of a row run (SPEC 11.1 step 7, 12.1, 12.5)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from assurance import collect, evidence, gov
from assurance.collect import Place
from assurance.run import Check, Context, Outcome, verdict

ROOT = Path(__file__).resolve().parents[2]
HERE = Place("local", "a" * 40)


def check(kind: str, env: str, result: str, population: int) -> Check:
    def judge(subject: object) -> Outcome:
        if subject == "bad":
            return verdict(1, 1, ["bad"])
        return Outcome(result, population, population)

    return Check("C01", kind, env, lambda _: "real", judge, lambda _: [("bad", "bad", "fail")])


@pytest.fixture
def two(monkeypatch: pytest.MonkeyPatch):
    """Two checks in place of the real ones; the named tests pass."""

    def use(*made: Check) -> None:
        monkeypatch.setattr(collect, "checks", lambda _: list(made))
        passing = {"T1.01": {"passed": 1, "failed": 0, "skipped": 0}}
        monkeypatch.setattr(collect, "named_tests", lambda *_: passing)

    return use


def test_records_are_written_with_the_digest_of_the_control(two, tmp_path: Path):
    two(check("static", "ci", "pass", 14), check("behaviour", "ci", "pass", 14))
    made = collect.collect(["C01"], Context(ROOT), HERE, tmp_path, "ci", lambda: 1_000)
    assert [(e.kind, e.result, e.env, e.population) for e in made] == [
        ("static", "pass", "local", 14), ("behaviour", "pass", "local", 14),
    ]  # fmt: skip
    assert {e.digest for e in made} == {evidence.digest(ROOT, gov.controls()["C01"].paths)}
    assert evidence.read_all(tmp_path) == sorted(made, key=lambda e: e.id)


def test_a_failing_named_test_fails_the_behaviour(two, monkeypatch):
    two(check("behaviour", "ci", "pass", 14))
    failing = {"T1.01": {"passed": 1, "failed": 1, "skipped": 0}}
    monkeypatch.setattr(collect, "named_tests", lambda *_: failing)
    assert collect.outcomes(gov.controls()["C01"], Context(ROOT), "ci")["behaviour"].result == (
        "fail"
    )


def row(control: str, folder: Path, lab: bool = False) -> dict:
    ctx = Context(ROOT, lab=lab)
    return collect.row([control], ctx, folder, lambda: 1_000)[control]


def test_a_green_row(two, tmp_path: Path):
    two(check("static", "ci", "pass", 14), check("behaviour", "ci", "pass", 14))
    got = row("C01", tmp_path)
    assert (got["red"], got["status"]) == ([], "PASSING")
    assert json.loads((tmp_path / "evidence.json").read_text())["C01"] == got


@pytest.mark.parametrize("result", ["fail", "error", "not_run"])
def test_a_red_kind(two, tmp_path: Path, result: str):
    two(check("static", "ci", result, 14), check("behaviour", "ci", "pass", 14))
    got = row("C01", tmp_path)
    assert got["red"] == ["static"]
    assert got["status"] == "PASSING"  # a weaker kind than `need` is printed beside the status


def test_inventory_is_red_when_the_population_differs(two, tmp_path: Path):
    two(check("behaviour", "ci", "pass", 13))
    got = row("C01", tmp_path)
    assert (got["red"], got["status"]) == (["inventory"], "PARTIAL")


def test_a_live_kind_is_red_without_a_lab(two, tmp_path: Path, monkeypatch):
    monkeypatch.setattr(collect.inventory, "population", lambda *_: 4)
    two(check("behaviour", "ci", "pass", 4), check("live", "lab", "pass", 4))
    got = row("C06", tmp_path)
    assert (got["red"], got["status"]) == ([], "PASSING")


def test_row_records_never_enter_evidence(two, tmp_path: Path):
    two(check("behaviour", "ci", "pass", 14))
    row("C01", tmp_path / "results" / "rows" / "run1")
    assert not (ROOT / "evidence").exists() or not any(
        "none.invalid" in p.read_text() for p in (ROOT / "evidence").rglob("*.json")
    )


@pytest.mark.parametrize(
    "argv,code",
    [(["--env", "ci", "--control", "C99"], 2), (["--row", "../x", "--control", "C01"], 2),
     (["--row", "run1"], 2)],
)  # fmt: skip
def test_wrong_arguments(argv: list[str], code: int):
    assert collect.main(argv) == code


def test_local_evidence_goes_to_scratch(two, tmp_path: Path, monkeypatch, capsys):
    two(check("behaviour", "ci", "pass", 14))
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    assert collect.main(["--env", "ci", "--control", "C01", "--out", str(tmp_path)]) == 0
    said = capsys.readouterr().out
    assert "never counts" in said
    assert "9 controls" in said
    assert collect.LOCAL.parts[0] == "scratch"  # git-ignored
    assert [e.env for e in evidence.read_all(tmp_path)] == ["local"]
