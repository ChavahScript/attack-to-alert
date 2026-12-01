"""`make pull-evidence [RUN]`: download the evidence artifact of a CI run, check it, keep it.

    python -m assurance.pull [RUN_ID]

Needs the GitHub CLI, signed in. A record is kept only if it names a commit of this repository, its
digest is that of the files at that commit, and its run URL is that of the run.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import tempfile
from collections.abc import Sequence
from pathlib import Path, PurePosixPath

from assurance import evidence, gov
from assurance.evidence import Evidence

ARTIFACT = "evidence"


def digest_at(root: Path, commit: str, globs: Sequence[str]) -> str:
    """The digest of the files as they were at a commit."""
    listed = _git(root, "ls-tree", "-r", "-z", "--name-only", commit).decode().split("\0")
    files = {}
    for pattern in globs:
        for name in listed:
            if name and PurePosixPath(name).full_match(pattern):
                files[name] = _git(root, "show", f"{commit}:{name}")
    return evidence.digest_of(files)


def _git(root: Path, *args: str) -> bytes:
    return subprocess.run(["git", "-C", str(root), *args], check=True, capture_output=True).stdout


def problem(root: Path, item: Evidence, run_id: str) -> str:
    """Why a downloaded record may not be kept, or an empty text."""
    controls = gov.controls(root)
    if item.control not in controls:
        return "unknown control"
    if item.env != "ci":
        return f"env is {item.env}"
    if not item.run_url.endswith(f"/actions/runs/{run_id}"):
        return "another run"
    try:
        wanted = digest_at(root, item.commit, controls[item.control].paths)
    except subprocess.CalledProcessError:
        return "unknown commit"
    return "" if wanted == item.digest else "another digest"


def keep(root: Path, folder: Path, run_id: str) -> tuple[int, list[str]]:
    kept, problems = 0, []
    for item in evidence.read_all(folder):
        wrong = problem(root, item, run_id)
        if wrong:
            problems.append(f"{item.id}: {wrong}")
        elif not (root / "evidence" / item.control / f"{item.id}.json").exists():
            evidence.write(root / "evidence", item)
            kept += 1
    return kept, problems


def newest_run() -> str:
    command = ["gh", "run", "list", "--workflow", "scan.yml", "--branch", "main", "--status",
               "completed", "--limit", "1", "--json", "databaseId"]  # fmt: skip
    done = subprocess.run(command, check=True, capture_output=True, text=True)
    return str(json.loads(done.stdout)[0]["databaseId"])


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m assurance.pull")
    parser.add_argument("run", nargs="?", default="")
    args = parser.parse_args(argv)
    try:
        run_id = args.run or newest_run()
        with tempfile.TemporaryDirectory() as folder:
            command = ["gh", "run", "download", run_id, "--name", ARTIFACT, "--dir", folder]
            subprocess.run(command, check=True)
            kept, problems = keep(gov.ROOT, Path(folder), run_id)
    except (subprocess.CalledProcessError, FileNotFoundError, IndexError, gov.Invalid) as error:
        print(error, file=sys.stderr)
        return 1
    for line in problems:
        print(line)
    print(f"{kept} records kept, {len(problems)} refused")
    return 1 if problems or not kept else 0


if __name__ == "__main__":
    sys.exit(main())
