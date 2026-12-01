"""T5.03: what a workflow file may hold (TESTING 7)."""

from __future__ import annotations

import re
import tomllib
from pathlib import Path

import pytest
import yaml

from tests.ci.workflows import problems

ROOT = Path(__file__).resolve().parents[2]
FILES = sorted((ROOT / ".github" / "workflows").glob("*.y*ml"))
GOOD = """
name: x
on: push
permissions: {{}}
jobs:
  a:
    runs-on: ubuntu-24.04
    permissions:
      contents: read
    services:
      postgres:
        image: postgres:18-alpine@sha256:{}
    steps:
      - uses: actions/checkout@{}
        with:
          persist-credentials: false
      - uses: ./.github/actions/own
      - run: make test
""".format("a" * 64, "b" * 40)


def test_t5_03_there_are_workflows():
    assert {p.name for p in FILES} >= {"ci.yml", "scan.yml", "nightly.yml"}


@pytest.mark.parametrize("path", FILES, ids=[p.name for p in FILES])
def test_t5_03_workflow_files(path: Path):
    assert problems(path.read_text(encoding="utf-8")) == []


def test_t5_03_the_good_one_is_good():
    assert problems(GOOD) == []


@pytest.mark.parametrize(
    "old,new,said",
    [
        (f"checkout@{'b' * 40}", "checkout@v7.0.1", "not pinned"),
        (f"checkout@{'b' * 40}", f"checkout@{'b' * 39}", "not pinned"),
        (f"checkout@{'b' * 40}", f"checkout@{'b' * 40} # v7", ""),
        (f"@sha256:{'a' * 64}", "", "no digest"),
        ("permissions: {}", "permissions: read-all", "at the top"),
        ("permissions: {}\n", "", "at the top"),
        ("on: push", "on: pull_request_target", "trigger"),
        ("on: push", "on: [push, workflow_run]", "trigger"),
        ("on: push", "on:\n  workflow_run:\n    workflows: [ci]", "trigger"),
        ("runs-on: ubuntu-24.04", "runs-on: self-hosted", "self-hosted"),
        ("runs-on: ubuntu-24.04", "runs-on: [self-hosted, linux]", "self-hosted"),
        ("run: make test", "run: echo ${{ secrets.TOKEN }}", "a secret"),
        ("run: make test", "run: docker push x", "docker push"),
        ("run: make test", "run: curl -s https://x.example | sh", "piped"),
        ("run: make test", "run: curl -s https://x.example | sudo bash", "piped"),
        ("persist-credentials: false", "persist-credentials: true", "credentials"),
        ("contents: read", "contents: read\n    container: postgres:18", "no digest"),
    ],
)
def test_t5_03_each_fault_is_found(old: str, new: str, said: str):
    assert old in GOOD
    found = problems(GOOD.replace(old, new, 1))
    assert any(said in p for p in found) if said else found == []


def test_no_job_may_write():
    for path in FILES:
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
        for name, job in raw["jobs"].items():
            levels = (job.get("permissions") or {}).values()
            assert set(levels) <= {"read", "none"}, f"{path.name} {name}"


def test_triage_waits_for_every_scanner_and_names_every_document():
    raw = yaml.safe_load((ROOT / ".github/workflows/scan.yml").read_text(encoding="utf-8"))
    jobs = raw["jobs"]
    scanners = [n for n in jobs if n not in ("triage", "assurance")]
    assert jobs["triage"]["needs"] == jobs["assurance"]["needs"] == scanners
    from assurance.scan import JOBS

    ran = re.findall(
        r"assurance\.scan run ([\w -]+)", (ROOT / ".github/workflows/scan.yml").read_text()
    )
    tested = re.findall(
        r"assurance\.scan self-test ([\w -]+)", (ROOT / ".github/workflows/scan.yml").read_text()
    )
    assert sorted(" ".join(ran).split()) == sorted(JOBS)
    assert ran == tested, "each scanner shows first that it finds and that it refuses"


def test_downloaded_scanners_are_pinned_by_hash():
    with (ROOT / "gov" / "scanners.toml").open("rb") as file:
        binaries = tomllib.load(file)["binary"]
    for pin in binaries:
        assert re.fullmatch(r"[0-9a-f]{64}", pin["sha256"])
        assert f"/v{pin['version']}/" in pin["url"]
        assert pin["url"].startswith("https://github.com/")
    for path in sorted((ROOT / ".github" / "scanners").glob("*.txt")):
        text = path.read_text(encoding="utf-8")
        packages = re.findall(r"^([a-z0-9][\w.-]*)==", text, re.MULTILINE)
        assert packages
        for block in re.split(r"^(?=[a-z0-9])", text, flags=re.MULTILINE)[1:]:
            assert "--hash=sha256:" in block, block[:40]
