"""The job `rules` of TESTING section 7: its planted finding and its empty target."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from tests.rules.fixtures import ROOT
from tests.support import needs

needs("engine/load.py", "tools/rules_check.py", "tools/verify_sources.py")

from tools import rules_check  # noqa: E402

CATALOGS = ROOT / "gov" / "catalogs"


@pytest.fixture
def tree(tmp_path: Path) -> Path:
    if not (CATALOGS / "enterprise-attack-20.1.json").exists():
        pytest.skip("make verify-sources fetches the catalog")
    shutil.copy(ROOT / "SOURCES.toml", tmp_path / "SOURCES.toml")
    (tmp_path / "gov").mkdir()
    (tmp_path / "gov" / "catalogs").symlink_to(CATALOGS)
    ignore = shutil.ignore_patterns("semgrep")
    shutil.copytree(ROOT / "rules", tmp_path / "rules", ignore=ignore)
    return tmp_path


def test_identifiers_of_the_rules_are_in_force(tree: Path) -> None:
    assert rules_check.identifiers(tree) == []


@pytest.mark.parametrize(
    "name, state", [("T1562.008", "revoked"), ("T1562", "revoked"), ("T9999", "unknown")]
)
def test_a_planted_identifier_is_found(tree: Path, name: str, state: str) -> None:
    path = tree / "rules" / "R10.yml"
    text = path.read_text(encoding="utf-8").replace("attack.t1685", f"attack.{name.lower()}")
    path.write_text(text, encoding="utf-8")
    (line,) = rules_check.identifiers(tree)
    assert state in line
    assert name in line
    assert "R10.yml" in line


def test_without_the_catalog_it_says_so(tmp_path: Path) -> None:
    shutil.copy(ROOT / "SOURCES.toml", tmp_path / "SOURCES.toml")
    (tmp_path / "rules").mkdir()
    assert "catalog" in rules_check.identifiers(tmp_path)[0]


def test_an_empty_target_fails(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    shutil.copy(ROOT / "SOURCES.toml", tmp_path / "SOURCES.toml")
    (tmp_path / "rules").mkdir()
    (tmp_path / "tests").mkdir()
    monkeypatch.setattr(rules_check, "ROOT", tmp_path)
    assert rules_check.main() == 1
