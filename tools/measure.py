"""`make measure`: the numbers of README and AGENT-WORKFLOW that come from tests, counted.

    python -m tools.measure [--out results/measured.json]

Runs named tests once and counts their cases; compares the authorization function with the second
table case by case. Needs the development database for the layers. Nothing is typed in by hand.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "results" / "measured.json"
# name of the claim: (first words of the test functions, what is counted)
TESTS = {
    "guard rows": ("test_t0_01_examples", "GX01 to GX60"),
    "forged tokens refused": ("test_t1_12_forged", "TX01 to TX16"),
    "engine mutants killed": ("test_t4_20_mutant_is_killed", "13 planted lines"),
    "status mutants killed": ("test_t6_03_mutants_die", "13 planted changes"),
    "routes that hold under deny-all": ("test_t2_12_l1", "14 routes"),
    "routes that hold under allow-all": ("test_t2_13_l2", "14 routes"),
    "routes that hold without row security": ("test_t2_14_l3", "14 routes"),
    "planted bad cases caught": ("test_t6_08", "the checks of nine controls"),
    "own patch rows that turn red": ("test_every_own_row_that_is_a_patch", "in process"),
}


def authorization() -> dict[str, int]:
    from payables.authz import authorize
    from tests.security.allow_table import expected
    from tests.security.test_exhaustive import universe

    cases = mismatches = allowed = human = 0
    for person, action, resource in universe():
        found = authorize(person, action, resource)
        cases += 1
        mismatches += tuple(found) != expected(person, action, resource)
        allowed += found.allow
        human += found.needs_human
    return {"cases": cases, "mismatches": mismatches, "allowed": allowed, "needs_human": human}


def cases(words: list[str]) -> Iterator[tuple[str, str]]:
    with tempfile.TemporaryDirectory() as folder:
        report = Path(folder) / "report.xml"
        subprocess.run(
            [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "tests", "-k",
             " or ".join(words), "-m", "not lab", f"--junitxml={report}"],
            cwd=ROOT, capture_output=True, check=False,
        )  # fmt: skip
        for case in ET.parse(report).iter("testcase"):  # noqa: S314 - written by our own pytest
            bad = case.find("failure") is not None or case.find("error") is not None
            skipped = case.find("skipped") is not None
            yield case.get("name", ""), "failed" if bad else "skipped" if skipped else "passed"


def counted() -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {
        name: {"of": what, "passed": 0, "failed": 0, "skipped": 0}
        for name, (_, what) in TESTS.items()
    }
    for case, result in cases([word for word, _ in TESTS.values()]):
        for name, (word, _) in TESTS.items():
            out[name][result] += case.startswith(word)
    return out


def collected() -> dict[str, int]:
    done = subprocess.run(
        [sys.executable, "-m", "pytest", "--collect-only", "-q", "-m", "unit"],
        cwd=ROOT, capture_output=True, text=True, check=False,
    )  # fmt: skip
    unit = sum("::" in line for line in done.stdout.splitlines())
    done = subprocess.run(
        [sys.executable, "-m", "pytest", "--collect-only", "-q", "-m", "db"],
        cwd=ROOT, capture_output=True, text=True, check=False,
    )  # fmt: skip
    return {"unit": unit, "db": sum("::" in line for line in done.stdout.splitlines())}


def listed_tests() -> dict[str, int]:
    """Test ids of TESTING, and how many of them a test function carries."""
    import re

    from tools.threats import existing_tests

    text = (ROOT / "docs" / "TESTING.md").read_text(encoding="utf-8")
    ids = set()
    for a, b, c in re.findall(r"^\| T(\d)\.(\d\d)(?: to T\d\.(\d\d))?", text, re.MULTILINE):
        ids |= {f"T{a}.{n:02d}" for n in range(int(b), int(c or b) + 1)}
    return {"listed": len(ids), "with a test": len(ids & existing_tests(ROOT))}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m tools.measure", description=__doc__)
    parser.add_argument("--out", type=Path, default=OUT)
    args = parser.parse_args(argv)
    head = subprocess.run(
        ["git", "-C", str(ROOT), "rev-parse", "HEAD"], check=True, capture_output=True, text=True
    ).stdout.strip()
    result = {
        "commit": head,
        "date": datetime.now(UTC).date().isoformat(),
        "command": "make measure",
        "authorization": authorization(),
        "collected tests": collected(),
        "test ids of TESTING": listed_tests(),
        **counted(),
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(result, indent=1) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=1))
    bad = [n for n in TESTS if result[n]["failed"] or not result[n]["passed"]]  # type: ignore[index]
    return 1 if bad or result["authorization"]["mismatches"] else 0  # type: ignore[index]


if __name__ == "__main__":
    sys.exit(main())
