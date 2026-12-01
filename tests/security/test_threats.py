"""T2.18: every row of the threat list names a test that exists."""

from __future__ import annotations

import ast
import re
from typing import Any

import pytest
import yaml

from tests.support import ROOT, needs

needs("gov/threats.yaml")

NAME = re.compile(r"T(\d+)\.(\d{2})")


def existing() -> set[str]:
    """Every id `Tn.nn` for which a test function stands under `tests/`."""
    found = set()
    for path in (ROOT / "tests").rglob("test_*.py"):
        for node in ast.walk(ast.parse(path.read_text())):
            if isinstance(node, ast.FunctionDef | ast.ClassDef):
                match = re.match(r"(?:test_t|TestT)(\d+)_?(\d{2})", node.name)
                if match:
                    found.add(f"T{match[1]}.{match[2]}")
    return found


@pytest.fixture(scope="module")
def rows() -> list[dict[str, Any]]:
    data = yaml.safe_load((ROOT / "gov" / "threats.yaml").read_text())
    listed = data if isinstance(data, list) else next(v for v in data.values() if type(v) is list)
    return list(listed)


def named(row: dict[str, Any]) -> list[str]:
    return NAME.findall(str(row.get("test") or row.get("tests") or ""))


def test_t2_18_every_row_names_a_test(rows: list[dict[str, Any]]) -> None:
    assert len(rows) == 32
    assert [r["id"] for r in rows if not named(r)] == []


# Tests of milestones that are not finished. Nothing else may be missing, and an entry that has come
# to exist is simply no longer needed.
NOT_YET = {"T4.24", "T5.01", "T5.02", "T5.03", "T5.06"}


def test_t2_18_every_named_test_exists(rows: list[dict[str, Any]]) -> None:
    have = existing() | NOT_YET
    missing = {}
    for row in rows:
        ids = {f"T{a}.{b}" for a, b in named(row)}
        if ids - have:
            missing[row["id"]] = sorted(ids - have)
    assert missing == {}


def test_t2_18_every_named_test_is_in_the_list_of_tests(rows: list[dict[str, Any]]) -> None:
    listed = set(re.findall(r"T\d\.\d{2}", (ROOT / "docs" / "TESTING.md").read_text()))
    assert {f"T{a}.{b}" for row in rows for a, b in named(row)} <= listed


def test_t2_18_the_list_equals_the_document(rows: list[dict[str, Any]]) -> None:
    text = (ROOT / "docs" / "THREAT-MODEL.md").read_text()
    documented = re.findall(r"^\| (TM\d{2}) \|", text, re.MULTILINE)
    assert [r["id"] for r in rows] == documented
