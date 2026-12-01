"""T6.09: what is generated, and that it equals its rebuild (SPEC 12.5)."""

from __future__ import annotations

import re
import shutil
from dataclasses import replace
from pathlib import Path

import pytest

from assurance import blast, evidence, gov, matrix
from assurance.collect import Place, record
from assurance.run import Outcome

ROOT = Path(__file__).resolve().parents[2]
NOW = 1_800_000_000
COMMIT = "c" * 40
PLACE = Place("ci", COMMIT, "https://ci.example/actions/runs/1")


@pytest.fixture
def tree(tmp_path: Path) -> Path:
    """The parts of the repository that the generators read."""
    ignored = shutil.ignore_patterns("__pycache__", "run", "catalogs")
    for name in ("gov", "payables", "migrations", "collector", "respond", "rules", "engine",
                 "assurance", "lab"):  # fmt: skip
        shutil.copytree(ROOT / name, tmp_path / name, ignore=ignored)
    for name in ("uv.lock", "suppressions.yaml"):
        shutil.copy(ROOT / name, tmp_path / name)
    return tmp_path


def basis(root: Path, **changes) -> matrix.Basis:
    raw = {c["id"]: c["population"] for c in gov.read(root, "controls.yaml")["controls"]}
    made = matrix.Basis(NOW, "", raw, tuple(e.id for e in evidence.read_all(root / "evidence")))
    return replace(made, **changes)


def give(root: Path, name: str, at: int = NOW - 60, lab_id: str = "", **changes) -> None:
    control = gov.controls(root)[name]
    raw = {c["id"]: c["population"] for c in gov.read(root, "controls.yaml")["controls"]}
    place = replace(PLACE, env=control.env, run_url=PLACE.run_url, lab_id=lab_id)
    digest = evidence.digest(root, control.paths, lab_id)
    outcome = Outcome(changes.get("result", "pass"), raw[name], raw[name])
    evidence.write(
        root / "evidence", record(control, control.rule.need, outcome, place, digest, at)
    )


def test_t6_09_a_rebuild_is_identical(tree: Path):
    give(tree, "C01")
    give(tree, "C02", lab_id="00112233")
    matrix.write(tree / "out", matrix.render(tree, basis(tree, lab_id="00112233")))
    assert matrix.differences(tree, tree / "out") == []
    assert matrix.main(["--root", str(tree), "--check"]) == 0


def test_t6_09_time_does_not_change_it_and_an_edit_does(tree: Path):
    matrix.write(tree / "out", matrix.render(tree, basis(tree)))
    give(tree, "C01")  # newer evidence is not in the basis, so the old files stay as they are
    assert matrix.differences(tree, tree / "out") == []
    path = tree / "out" / "matrix.md"
    path.write_text(path.read_text().replace("NOT_EVIDENCED", "PASSING", 1))
    assert matrix.differences(tree, tree / "out") == ["matrix.md"]
    assert matrix.main(["--root", str(tree), "--check"]) == 1
    (tree / "out" / "extra.md").write_text("by hand")
    assert matrix.differences(tree, tree / "out") == ["extra.md", "matrix.md"]


def test_t6_09_evidence_that_is_gone_is_an_error(tree: Path):
    give(tree, "C01")
    matrix.write(tree / "out", matrix.render(tree, basis(tree)))
    for path in (tree / "evidence").rglob("*.json"):
        path.unlink()
    assert matrix.main(["--root", str(tree), "--check"]) == 65


def test_t6_09_a_changed_file_of_a_control_changes_it(tree: Path):
    give(tree, "C01")
    matrix.write(tree / "out", matrix.render(tree, basis(tree)))
    assert "| C01 | PASSING |" in (tree / "out" / "matrix.md").read_text()
    with (tree / "payables" / "routes.py").open("a") as file:
        file.write("# changed\n")
    assert "matrix.md" in matrix.differences(tree, tree / "out")


@pytest.mark.skipif(not (ROOT / "out").exists(), reason="nothing generated yet")
def test_t6_09_the_files_of_this_repository():
    assert matrix.differences(ROOT, ROOT / "out") == []


def test_every_file_names_its_time_and_its_evidence(tree: Path):
    give(tree, "C01")
    made = matrix.render(tree, basis(tree))
    only = evidence.read_all(tree / "evidence")[0].id
    for name in matrix.FILES:
        assert f"now: {NOW}" in made[name]
        assert only in made[name]


def test_no_percentage_is_ever_printed(tree: Path):
    for name in gov.controls(tree):
        give(tree, name, lab_id="00112233" if gov.controls(tree)[name].env == "lab" else "")
    made = matrix.render(tree, basis(tree, lab_id="00112233"))
    for text in made.values():
        assert "%" not in text
        assert not re.search(r"\bper ?cent|\bcomplian|\bsatisfied by", text, re.IGNORECASE)
    assert made["matrix.md"].count("PASSING") == 9
    assert "12 of 15 statements are enforced" in made["policies.md"]


def test_an_empty_population_is_never_green(tree: Path):
    for name in gov.controls(tree):
        give(tree, name, lab_id="00112233" if gov.controls(tree)[name].env == "lab" else "")
    for empty in (0, None):
        at = basis(tree, lab_id="00112233", populations=dict.fromkeys(gov.controls(tree), empty))
        assert "PASSING" not in matrix.render(tree, at)["matrix.md"]


def test_another_lab_is_another_digest(tree: Path):
    give(tree, "C02", lab_id="00112233")
    assert "| C02 | PASSING |" in matrix.render(tree, basis(tree, lab_id="00112233"))["matrix.md"]
    changed = matrix.render(tree, basis(tree, lab_id="44556677"))["matrix.md"]
    assert "| C02 | STALE_CHANGED |" in changed


def test_evidence_expires_and_the_residual_goes_back(tree: Path):
    for name in ("C03",):
        give(tree, name)
    write_runs(tree, [("C03.F1", "C03", "off", "S02b", "worked", 1), twin("S02b")])
    fresh = matrix.render(tree, basis(tree))["register.md"]
    assert re.search(r"^\| RK03 .*\| 1 \(r0\) \| 0 \(r1\) \| MODERATE \|.*\| LOW \|", fresh, re.M)
    late = basis(tree, now=NOW + 259_200)
    old = matrix.render(tree, late)["register.md"]
    assert re.search(r"^\| RK03 .*\| MODERATE \| C03 STALE_OLD \| MODERATE \|", old, re.M)


def test_rk06_stays_high_and_asks_for_an_acceptance(tree: Path):
    give(tree, "C09")
    made = matrix.render(tree, basis(tree))
    row = next(x for x in made["register.md"].splitlines() if x.startswith("| RK06"))
    assert "| not measured | not measured | HIGH | C09 PASSING | HIGH | accept | OUTSIDE" in row
    assert "RK06" in made["board.md"].partition("Decisions")[2]


def test_the_page_has_five_indicators_and_three_decisions(tree: Path):
    text = matrix.render(tree, basis(tree))["board.md"]
    table = text.partition("| Indicator")[2].partition("```")[0]
    assert len(re.findall(r"^\| (?!-)", table, re.M)) == 5
    assert len(re.findall(r"^\d\. ", text, re.M)) == 3
    assert text.count("```mermaid") == 1


# Blast --------------------------------------------------------------------------------------------

COLUMNS = ("run", "row", "control", "kind", "scenario", "outcome", "tenants", "alert_s")


def twin(scenario: str) -> tuple:
    return ("main", "C03", "twin", scenario, "blocked", 0)


def write_runs(root: Path, runs: list[tuple], quick: bool = False) -> None:
    folder = root / "results" / ("quick" if quick else "")
    folder.mkdir(parents=True, exist_ok=True)
    lines = [",".join(COLUMNS)]
    lines += [f"r{n},{','.join(map(str, run))}," for n, run in enumerate(runs)]
    (folder / "rows.csv").write_text("\n".join(lines) + "\n")


@pytest.mark.parametrize(
    "scenario,outcome,tenants,want",
    [
        ("S01a", "worked", 1, 1), ("S01a", "worked", 2, 2), ("S01a", "blocked", 0, 0),
        ("S02a", "worked", 0, 1), ("S03", "worked", 0, 2), ("S06a", "worked", 0, 2),
        ("S06a", "blocked", 0, 0), ("S05", "worked", 1, 1),
    ],
)  # fmt: skip
def test_blast(scenario: str, outcome: str, tenants: int, want: int):
    run = {"scenario": scenario, "outcome": outcome, "tenants": str(tenants)}
    assert blast.blast_of(run) == want


def test_blast_is_measured_or_it_is_not(tree: Path):
    nothing = blast.measure([], ["S01a"], ["C01"], False)
    assert (nothing.before, nothing.after) == (None, None)
    write_runs(
        tree,
        [
            ("C01.F1", "C01", "off", "S01a", "blocked", 0),
            ("PAIR1", "none", "off", "S01a", "worked", 2),
            ("C05.F2", "C05", "off", "S01a", "worked", 2),  # not a key control of this risk
            ("C02.F3", "C02", "off", "S01a", "failed", 0),  # VOID
            ("main", "C01", "twin", "S01a", "blocked", 0),
        ],
    )
    runs, quick = blast.read(tree / "results")
    got = blast.measure(runs, ["S01a", "S01b"], ["C01", "C02"], quick)
    assert (got.before, got.after, got.before_runs, got.after_runs) == (2, 0, ("r0", "r1"), ("r4",))
    assert blast.measure(runs[2:3], ["S01a"], ["C01"], quick).before is None


def test_quick_runs_are_said_to_be_quick(tree: Path):
    write_runs(tree, [("C03.F1", "C03", "off", "S02b", "worked", 1)], quick=True)
    text = matrix.render(tree, basis(tree))["register.md"]
    assert "1 (r0; one seed per row)" in text
