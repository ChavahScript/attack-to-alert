"""The scanner comparison of EVALUATION section 10: what counts as found, and for which reason."""

from __future__ import annotations

import csv
import subprocess
from pathlib import Path

import pytest

from tests.support import needs

needs("weak/meta.yaml", "weak/W15.patch")

from tools import scanner_compare as sc  # noqa: E402
from tools.scanner_compare import Hit  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]


def hit(rule: str = "SG1", path: str = "payables/routes.py", line: int = 1, *cwe: str) -> Hit:
    return Hit(rule, path, line, frozenset(cwe))


def test_hits_read_cwe_numbers_in_both_forms():
    raw = {
        "paths": {"scanned": ["a.py"]},
        "results": [
            {"check_id": "x.y.one", "path": "a.py", "start": {"line": 3},
             "extra": {"metadata": {"cwe": ["CWE-89: SQL", "CWE-20: input"]}}},
            {"check_id": "two", "path": "a.py", "start": {"line": 4},
             "extra": {"metadata": {"cwe": "CWE-287: x"}}},
            {"check_id": "three", "path": "a.py", "start": {"line": 5}},
        ],
    }  # fmt: skip
    found = sc.hits(raw)
    assert [(h.rule, sorted(h.cwe)) for h in found] == [
        ("one", ["20", "89"]), ("two", ["287"]), ("three", []),
    ]  # fmt: skip
    with pytest.raises(ValueError, match="nothing was scanned"):
        sc.hits({"paths": {"scanned": []}, "results": []})


def test_what_is_on_the_clean_tree_is_not_found():
    old = [hit(line=5)]
    assert sc.fresh([hit(line=7)], old) == []  # moved by the patch
    assert len(sc.fresh([hit(line=7), hit(line=20)], old)) == 2
    assert sc.fresh([hit("SG2")], old) == [hit("SG2")]
    assert sc.fresh([], old) == []


@pytest.mark.parametrize(
    "new,want",
    [
        ([], sc.MISSED),
        ([hit("SG1")], sc.RIGHT),
        ([hit("SG6")], sc.OTHER),
        ([hit("SG1", "payables/files.py")], sc.OTHER),
        ([hit("stock", "payables/routes.py", 1, "862")], sc.RIGHT),
        ([hit("stock", "payables/routes.py", 1, "20")], sc.OTHER),
        ([hit("SG6"), hit("SG1")], sc.RIGHT),
    ],
)
def test_reasons(new, want):
    assert sc.verdict(new, ["payables/routes.py"], "862", frozenset({"SG1"})) == want


def test_changed_files_of_every_patch():
    for ident in sc.IDS:
        text = (ROOT / "weak" / f"{ident}.patch").read_text(encoding="utf-8")
        assert sc.changed_files(text), ident


def test_the_copy_is_the_committed_tree_with_the_patch(tmp_path: Path):
    """And a scanner is all that touches it: here one that looks for the changed line."""
    sc.tree_at(ROOT, tmp_path, ROOT / "weak" / "W15.patch")
    shown = subprocess.run(
        ["git", "-C", str(ROOT), "show", "HEAD:payables/files.py"], check=True, capture_output=True
    ).stdout
    assert (tmp_path / "payables" / "files.py").read_bytes() != shown
    assert not (tmp_path / ".git").exists()


def test_compare_with_a_scanner_that_sees_one_of_two(tmp_path: Path):
    seen: list[Path] = []

    def scanner(tree: Path) -> list[Hit]:
        seen.append(tree)
        text = (tree / "payables" / "routes.py").read_text(encoding="utf-8")
        asks = text.count('check(call.principal, "invoice.read"')
        always = [hit("noise", "payables/app.py")]
        return always if asks else [*always, hit("SG1")]

    rows, alarms = sc.compare(ROOT, ["W01", "W07"], {"semgrep_own": scanner})
    assert [(r["weakness"], r["semgrep_own"]) for r in rows] == [
        ("W01", sc.RIGHT), ("W07", sc.MISSED),
    ]  # fmt: skip
    assert alarms == {"semgrep_own": 1}
    assert all(r["semgrep_stock"] == r["codeql"] == r["schemathesis"] == sc.NOT_RUN for r in rows)
    assert not any(tree.exists() for tree in seen), "every copy is deleted"
    path = sc.write(tmp_path, rows, alarms)
    with path.open(encoding="utf-8", newline="") as file:
        lines = list(csv.DictReader(file))
    assert lines[-1]["semgrep_own"] == "1"
    assert len({r["commit"] for r in lines}) == 1


def test_arguments():
    assert sc.main(["--only", "W99"]) == 2
