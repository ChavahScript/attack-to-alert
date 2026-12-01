"""T4.24: the command behind `make eval SET=outside`, with one byte changed and in bad states."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from evalkit import freeze
from tests.rules.fixtures import ROOT

SECRET = b"GET /v1/invoices SEALED-CONTENT\n"


@pytest.fixture
def tree(tmp_path: Path) -> Path:
    """Rules, engine and evalkit of this tree, frozen, with one delivered outside file."""
    for folder in ("rules", "engine", "evalkit"):
        ignore = shutil.ignore_patterns("__pycache__", "semgrep")
        shutil.copytree(ROOT / folder, tmp_path / folder, ignore=ignore)
    (tmp_path / "rules" / "FREEZE.json").unlink(missing_ok=True)
    record = freeze.record(tmp_path, "0" * 40)
    (tmp_path / freeze.RECORD).write_text(json.dumps(record), encoding="utf-8")
    outside = tmp_path / "data" / "outside"
    outside.mkdir(parents=True)
    (outside / "O1a.yaml").write_bytes(SECRET)
    (tmp_path / "scenarios").mkdir()
    line = f"{hashlib.sha256(SECRET).hexdigest()}  O1a.yaml\n"
    (tmp_path / "scenarios" / "outside.sha256").write_text(line, encoding="utf-8")
    (tmp_path / "LOG.md").write_text("# Log\n", encoding="utf-8")
    return tmp_path


def evaluate(tree: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-B", "-m", "evalkit.evaluate", "--set", "outside"],
        cwd=tree,
        env={**os.environ, "PYTHONPATH": str(tree)},
        capture_output=True,
        text=True,
        check=False,
    )


def refused(tree: Path) -> str:
    outside = tree / "data" / "outside"
    outside.chmod(0)  # a look at the folder would be an error and not exit code 77
    try:
        done = evaluate(tree)
    finally:
        outside.chmod(0o700)
    assert done.returncode == 77, done.stderr
    assert "SEALED" not in done.stdout + done.stderr
    assert (tree / "LOG.md").read_text(encoding="utf-8") == "# Log\n"
    return done.stderr


def change(path: Path) -> None:
    data = bytearray(path.read_bytes())
    data[-2] ^= 1
    path.write_bytes(bytes(data))


@pytest.mark.parametrize("file", ["rules/R01.yml", "rules/R12.yml", "engine/oracle.py"])
def test_t4_24_one_byte_changed(tree: Path, file: str) -> None:
    change(tree / file)
    assert "not the released ones" in refused(tree)


def test_t4_24_a_file_more_and_a_file_less(tree: Path) -> None:
    (tree / "rules" / "R13.yml").write_text("title: x\n", encoding="utf-8")
    assert "not the released ones" in refused(tree)
    (tree / "rules" / "R13.yml").unlink()
    (tree / "rules" / "R07.yml").unlink()
    assert "not the released ones" in refused(tree)


def test_t4_24_nothing_frozen(tree: Path) -> None:
    (tree / freeze.RECORD).unlink()
    assert "nothing was frozen" in refused(tree)
    (tree / freeze.RECORD).write_text("{}", encoding="utf-8")
    assert "cannot be read" in refused(tree)


def test_t4_24_no_hashes_committed(tree: Path) -> None:
    (tree / "scenarios" / "outside.sha256").unlink()
    assert "no hashes" in refused(tree)


def test_a_delivered_file_with_another_hash(tree: Path) -> None:
    change(tree / "data" / "outside" / "O1a.yaml")
    done = evaluate(tree)
    assert done.returncode == 77
    assert "another hash" in done.stderr
    assert (tree / "LOG.md").read_text(encoding="utf-8") == "# Log\n"


def test_a_file_that_is_not_listed(tree: Path) -> None:
    (tree / "data" / "outside" / "O1z.yaml").write_bytes(SECRET)
    assert evaluate(tree).returncode == 77


def test_the_frozen_set_opens_and_is_logged(tree: Path) -> None:
    done = evaluate(tree)
    assert done.returncode == 0, done.stderr
    log = (tree / "LOG.md").read_text(encoding="utf-8")
    assert log.count("OPENED") == 1
    assert freeze.digest(tree) in log
    assert evaluate(tree).returncode == 0
    assert (tree / "LOG.md").read_text(encoding="utf-8").count("OPENED") == 2


def test_what_is_not_frozen_may_change(tree: Path) -> None:
    (tree / "rules" / "MISSES.md").write_text("more\n", encoding="utf-8")
    (tree / "engine" / "DIFFERENCES.md").write_text("more\n", encoding="utf-8")
    assert evaluate(tree).returncode == 0


def test_digest_is_the_one_of_spec_12_1(tmp_path: Path) -> None:
    (tmp_path / "rules").mkdir()
    (tmp_path / "engine").mkdir()
    (tmp_path / "rules" / "R01.yml").write_bytes(b"a\n")
    (tmp_path / "engine" / "x.py").write_bytes(b"b\n")
    lines = "".join(
        f"{name}\0{hashlib.sha256(data).hexdigest()}\n"
        for name, data in (("engine/x.py", b"b\n"), ("rules/R01.yml", b"a\n"))
    )
    assert freeze.digest(tmp_path) == hashlib.sha256(lines.encode()).hexdigest()
