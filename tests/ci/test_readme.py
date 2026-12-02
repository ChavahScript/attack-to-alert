"""T7.05 and T7.06: numbers of the README, and words that were not earned (EVALUATION 12)."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from tools import readme

ROOT = Path(__file__).resolve().parents[2]
README = (ROOT / "README.md").read_text(encoding="utf-8")
# EVALUATION section 12, as far as a program can read it.
WORDS = re.compile(
    r"penetration test|pentest|red team(?!ing)|ethical hack|\bSIEM\b|\bSplunk\b|\bQRadar\b|"
    r"SOC analyst|\bon call\b|24/7|mean time to respond|response time|"
    r"threat hunting|threat intelligence|malware analysis|forensics|zero false positives|"
    r"100 percent detection|proved secure|\bcompliant\b|\bcertified\b|\bSOC 2\b|\bISO 27001\b|"
    r"\bHIPAA\b|\bFedRAMP\b|\bCMMC\b|OCSF-compliant|\bnovel\b|first of its kind|\bproduction\b|"
    r"\benterprise\b|at scale|\breal time\b|\bfuzzing\b|\bcryptography\b|zero trust|"
    r"(?-i:\b(?:EDR|XDR|IDS|PCI|SOAR)\b)|jailbreak|model safety|\bbeats\b|formal verification|"
    r"someone else|a friend|outside person",
    re.IGNORECASE,
)
# Lines of the documents that use such a word to say no, to name a module that is not built, or for
# a thing of another name (a package, a product in a table of sources). A new one is looked at.
ALLOWED = {
    "AGENT-WORKFLOW.md": 0, "AWS-STAGE.md": 2, "CONTROLS.md": 0, "DATA-AND-TOOLS.md": 11,
    "DETECTION.md": 3, "GOVERNANCE.md": 1, "LAB-RUNBOOK.md": 0, "PLAN.md": 8, "SCENARIOS.md": 2,
    "SPEC.md": 8, "TESTING.md": 0, "THREAT-MODEL.md": 1,
}  # fmt: skip


def test_t7_05_the_results_are_what_the_files_give() -> None:
    assert readme.main(["--check"]) == 0


def test_t7_05_no_number_without_a_command() -> None:
    for row in readme.rows(ROOT):
        assert re.search(r"`(make|uv run python -m) ", row[3]), row[0]


def test_t7_05_every_command_runs_as_written() -> None:
    """A target of the Makefile or a command through uv: a bare `python` may be the system's."""
    targets = re.findall(r"^([a-z-]+):", (ROOT / "Makefile").read_text(encoding="utf-8"), re.M)
    for row in readme.rows(ROOT):
        for command in re.findall(r"`([^`]+)`", row[3]):
            words = command.split()
            made = words[0] == "make" and words[1] in targets
            assert made or words[:2] == ["uv", "run"], command


def test_t7_05_nothing_is_filled_without_a_results_file(tmp_path: Path) -> None:
    for name, own, held_out, _ in readme.rows(tmp_path):
        numbers = re.sub(r"\[X\]( of \d+| runs)*", "", own + held_out)
        assert not re.search(r"\d", numbers.replace("[X] of 100 runs", "")), name


def test_t7_05_a_changed_result_is_noticed(tmp_path: Path) -> None:
    (tmp_path / "results").mkdir()
    for path in (ROOT / "results").iterdir():
        if path.is_file():
            (tmp_path / "results" / path.name).write_bytes(path.read_bytes())
    (tmp_path / "README.md").write_text(README, encoding="utf-8")
    assert readme.main(["--check"], tmp_path) == 0
    made = json.loads((tmp_path / "results" / "measured.json").read_text())
    made["authorization"]["mismatches"] = 1
    (tmp_path / "results" / "measured.json").write_text(json.dumps(made))
    assert readme.main(["--check"], tmp_path) == 1


def test_t7_06_words_of_the_readme() -> None:
    before, _, rest = README.partition("## What it does not claim")
    _, _, after = rest.partition("\n## ")
    assert after
    assert WORDS.findall(before + after) == []


@pytest.mark.parametrize("name", sorted(p.name for p in (ROOT / "docs").glob("*.md")))
def test_t7_06_words_of_the_documents(name: str) -> None:
    if name == "EVALUATION.md":  # the list itself
        return
    lines = (ROOT / "docs" / name).read_text(encoding="utf-8").splitlines()
    found = [line[:120] for line in lines if WORDS.search(line)]
    assert len(found) <= ALLOWED[name], found


def test_t7_06_every_planted_word_is_found() -> None:
    for word in ("a penetration test", "our SIEM", "fully compliant", "beats RSigma", "zero trust"):
        assert WORDS.search(f"This is {word}.")


def test_t7_04_the_quick_start_holds_commands_and_none_of_the_lab() -> None:
    """The commands themselves are run by `python -m tools.fresh_clone`."""
    from tools.fresh_clone import commands

    found = commands(README)
    assert found[0] == "make setup"
    assert {"make test", "make dev-up", "make test-db", "make kill-matrix", "make dev-down"} <= {
        part.strip() for line in found for part in line.split("&&")
    }
    targets = set(re.findall(r"^([a-z-]+):", (ROOT / "Makefile").read_text(), re.MULTILINE))
    named = {
        w.split()[1] for line in found for w in line.split("&&") if w.strip().startswith("make")
    }
    assert named <= targets
    for block in ("make lab-up", "make rows"):
        with pytest.raises(ValueError, match="a command of the lab"):
            commands(f"## Quick start\n```sh\n{block}\n```\n")


def test_every_command_of_the_makefile_has_a_module() -> None:
    text = (ROOT / "Makefile").read_text(encoding="utf-8")
    for module in re.findall(r"(?:\$\(PY\)|python -m) ([a-z_.]+)", text):
        assert (ROOT / (module.replace(".", "/") + ".py")).exists(), module
