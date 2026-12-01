"""T7.04: the quick start of the README from a fresh clone in an empty folder.

    python -m tools.fresh_clone FOLDER [--without make verify-sources ...]

Clones this repository into FOLDER, reads the commands of the two code blocks under "Quick start"
in the README of the clone, and runs them there in order. Nothing of the lab is in those blocks.
Stops at nothing: every command is run and its exit code printed. Exit code 0 if all gave 0.
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
import time
from collections.abc import Sequence
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OWNER = ("make weak", "make run", "make row ", "make rows", "make lab", "make contain")


def commands(readme: str) -> list[str]:
    """The lines of the shell blocks in the section, comments cut off."""
    section = readme.partition("## Quick start")[2].partition("\n## ")[0]
    out = []
    for block in re.findall(r"```sh\n(.*?)```", section, re.DOTALL):
        out += [line.partition("#")[0].strip() for line in block.splitlines()]
    found = [line for line in out if line]
    if not found or any(line.startswith(OWNER) for line in found):
        raise ValueError("the quick start is empty, or holds a command of the lab")
    return found


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m tools.fresh_clone", description=__doc__)
    parser.add_argument("folder", type=Path)
    parser.add_argument("--without", action="append", default=[], help="a command to leave out")
    args = parser.parse_args(argv)
    clone = args.folder.resolve() / "attack-to-alert"
    if clone.exists():
        print(f"{clone} exists", file=sys.stderr)
        return 2
    subprocess.run(["git", "clone", "--quiet", str(ROOT), str(clone)], check=True)
    keep = ("PATH", "HOME", "TMPDIR", "LANG", "LC_ALL", "UV_CACHE_DIR")
    env = {k: os.environ[k] for k in keep if k in os.environ}
    bad = 0
    for command in commands((clone / "README.md").read_text(encoding="utf-8")):
        if command in args.without:
            print(f"left out  {command}", flush=True)
            continue
        start = time.monotonic()
        done = subprocess.run(
            ["bash", "-c", command], cwd=clone, env=env, capture_output=True, text=True, check=False
        )
        lines = (done.stdout + done.stderr).strip().splitlines()
        bad += done.returncode != 0
        took = time.monotonic() - start
        print(f"exit {done.returncode}  {took:6.1f} s  {command}", flush=True)
        for line in lines[-1:] if done.returncode == 0 else lines[-25:]:
            print(f"          {line}", flush=True)
    changed = subprocess.run(
        ["git", "-C", str(clone), "status", "--short"], capture_output=True, text=True, check=True
    ).stdout
    print(f"changed files in the clone: {changed.strip() or 'none'}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
