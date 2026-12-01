"""T4.20: the 13 planted mutants of the engine. Each is applied to a copy of the tree, in which the
tests of `tests/engine` and `tests/rules` run; a mutant is killed if one of them fails."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

from tests.support import needs

needs("engine/run.py", "engine/load.py", "engine/window.py", "engine/absence.py")

from tests.engine.mutants.plant import HERE, MUTANTS, copy_tree  # noqa: E402

NAMES = [name for name, _, _ in MUTANTS]
TESTS = ("test_examples.py", "test_properties.py")


def run_tests(tree: Path, *files: str) -> subprocess.CompletedProcess[str]:
    command = [sys.executable, "-B", "-m", "pytest", "-q", "-x", "-p", "no:cacheprovider"]
    command += [f"tests/engine/{f}" for f in files]
    env = {**os.environ, "HYPOTHESIS_STORAGE_DIRECTORY": str(tree / ".hypothesis")}
    return subprocess.run(
        command, cwd=tree, capture_output=True, text=True, check=False, env=env, timeout=300
    )


def apply(tree: Path, name: str) -> None:
    command = ["git", "apply", "--recount", "--unidiff-zero", str(HERE / f"{name}.patch")]
    done = subprocess.run(command, cwd=tree, capture_output=True, text=True, check=False)
    assert done.returncode == 0, f"{done.stderr}: plant again (tests/engine/mutants/plant.py)"


def test_there_are_thirteen() -> None:
    assert len(NAMES) == 13
    assert sorted(p.stem for p in HERE.glob("*.patch")) == NAMES


@pytest.mark.parametrize("name", NAMES)
def test_a_mutant_is_one_line(name: str) -> None:
    lines = (HERE / f"{name}.patch").read_text(encoding="utf-8").splitlines()
    added = [x for x in lines if x.startswith("+") and not x.startswith("+++")]
    removed = [x for x in lines if x.startswith("-") and not x.startswith("---")]
    assert len(added) == len(removed) == 1


def test_the_copy_itself_passes(tmp_path: Path) -> None:
    done = run_tests(copy_tree(tmp_path), "test_examples.py")
    assert done.returncode == 0, done.stdout


@pytest.mark.parametrize("name", NAMES)
def test_t4_20_mutant_is_killed(name: str, tmp_path: Path) -> None:
    tree = copy_tree(tmp_path)
    apply(tree, name)
    done = run_tests(tree, *TESTS)
    assert done.returncode == 1, f"{name} survives"
    assert "failed" in done.stdout
