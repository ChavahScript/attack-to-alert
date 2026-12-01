"""T0.13: `make verify-sources` fails on each planted fault, each with its own message."""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from pathlib import Path

import pytest

from tests.support import ROOT, needs

needs("tools/verify_sources.py")

CATALOG = "gov/catalogs/enterprise-attack.json"
BUNDLE = {
    "type": "bundle",
    "objects": [
        {
            "type": "attack-pattern",
            "revoked": revoked,
            "external_references": [{"source_name": "mitre-attack", "external_id": name}],
        }
        for name, revoked in (("T1078", False), ("T1562.008", True))
    ],
}


@pytest.fixture
def tree(tmp_path: Path) -> Path:
    """A small repository with one pinned catalog and one rule. It has no problem."""
    (tmp_path / "gov" / "catalogs").mkdir(parents=True)
    (tmp_path / "rules").mkdir()
    (tmp_path / CATALOG).write_text(json.dumps(BUNDLE))
    digest = hashlib.sha256((tmp_path / CATALOG).read_bytes()).hexdigest()
    (tmp_path / "SOURCES.toml").write_text(
        f"""\
[[source]]
name = "MITRE ATT&CK Enterprise (STIX)"
kind = "catalog"
version = "20.1"
commit = "0"
path = "{CATALOG}"
bytes = {(tmp_path / CATALOG).stat().st_size}
sha256 = "{digest}"
url = "https://example.com/enterprise-attack.json"
licence = "x"
licence_url = "https://example.com/licence"
may_redistribute = false
attribution = "x"
retrieved = 2026-12-01
"""
    )
    (tmp_path / "rules" / "R01.yml").write_text("tags: [attack.t1078]\n")
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    subprocess.run(
        ["git", "-C", str(tmp_path), "add", "--", "SOURCES.toml", "rules/R01.yml"], check=True
    )
    return tmp_path


def run(tree: Path) -> tuple[int, str]:
    done = subprocess.run(
        [sys.executable, "-m", "tools.verify_sources", "--offline", "--root", str(tree)],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    return done.returncode, done.stdout + done.stderr


def test_t0_13_no_fault(tree: Path) -> None:
    code, out = run(tree)
    assert code == 0, out


def test_t0_13_each_fault_has_its_own_message(tree: Path) -> None:
    clean = run(tree)[1].splitlines()
    messages: dict[str, set[str]] = {}

    def found(name: str) -> None:
        code, out = run(tree)
        assert code == 1, f"{name}: {out}"
        messages[name] = set(out.splitlines()[:-1]) - set(clean)
        assert messages[name], name

    catalog = tree / CATALOG
    good = catalog.read_bytes()
    catalog.write_bytes(good[:-1] + b" ")
    found("changed byte")
    catalog.write_bytes(good)

    stray = tree / "gov" / "catalogs" / "stray.json"
    stray.write_text("{}")
    found("unlisted file")
    stray.unlink()

    subprocess.run(["git", "-C", str(tree), "add", "-f", "--", CATALOG], check=True)
    found("tracked although it may not be redistributed")
    subprocess.run(["git", "-C", str(tree), "rm", "-q", "--cached", "--", CATALOG], check=True)

    rule = tree / "rules" / "R01.yml"
    rule.write_text("tags: [attack.t1562.008]\n")
    found("revoked identifier")
    rule.write_text("tags: [attack.t1078]\n")

    assert run(tree)[0] == 0
    kinds = [frozenset(m.split(":")[0].split(" ")[0] for m in found) for found in messages.values()]
    assert len(set(kinds)) == 4, messages
    assert any("T1562.008" in line for line in messages["revoked identifier"])


def test_t0_13_files_that_python_writes_by_itself_are_no_fault(tree: Path) -> None:
    (tree / "rules" / "__pycache__").mkdir()
    (tree / "rules" / "__pycache__" / "x.cpython-313.pyc").write_bytes(b"\xff\xfe T1562.008")
    status, out = run(tree)
    assert status == 0, out
