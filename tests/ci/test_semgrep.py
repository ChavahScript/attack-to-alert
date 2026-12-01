"""T5.04: SG1 to SG6, positive and negative files, and a clean `main` (TESTING 7)."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest
import yaml

from assurance import scan

ROOT = Path(__file__).resolve().parents[2]
RULES = [f"SG{n}" for n in range(1, 7)]
CASES = ROOT / "rules" / "semgrep" / "tests"

installed = pytest.mark.skipif(
    not (shutil.which("semgrep") or (scan.scanners() / "semgrep").exists()),
    reason="semgrep is not installed here; the job semgrep-own of scan.yml runs it",
)


def test_t5_04_six_rules_and_a_file_of_each_kind():
    raw = yaml.safe_load((ROOT / "rules" / "semgrep" / "SG.yml").read_text(encoding="utf-8"))
    assert [r["id"] for r in raw["rules"]] == RULES
    for rule in raw["rules"]:
        assert rule["severity"] == "ERROR"
        assert rule["paths"]["include"]
    assert {p.name for p in CASES.glob("*.py")} == {
        f"{r}_{k}.py" for r in RULES for k in ("bad", "good")
    }


@installed
def test_t5_04_found_in_the_bad_files():
    found = scan.rule_cases(ROOT, "bad")
    assert found == {f"{r}_bad.py": {r} for r in RULES}


@installed
def test_t5_04_not_found_in_the_good_files():
    assert scan.rule_cases(ROOT, "good") == {f"{r}_good.py": set() for r in RULES}


@installed
def test_t5_04_nothing_on_main():
    doc = scan.own_rules(ROOT, ROOT)
    assert doc.findings == ()
    assert doc.scanned > 20
