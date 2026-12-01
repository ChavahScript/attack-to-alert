"""What `rules-freeze-1` fixes: `rules/R*.yml` and `engine/*.py` (SPEC 11.6, DETECTION section 7).

    uv run python -m evalkit.freeze             prints the record
    uv run python -m evalkit.freeze --write     writes rules/FREEZE.json, done once by the owner
    uv run python -m evalkit.freeze --check     exit code 77 if a frozen file changed

The digest is the one of SPEC 12.1: SHA-256 over lines of path, NUL and the hash of the file.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
GLOBS = ("rules/R*.yml", "engine/*.py")
RECORD = "rules/FREEZE.json"
CHANGED = 77  # SPEC 17: a frozen thing was changed or opened too early


def frozen_files(root: Path) -> list[Path]:
    return sorted(p for g in GLOBS for p in root.glob(g))


def digest(root: Path) -> str:
    lines = []
    for path in frozen_files(root):
        name = path.relative_to(root).as_posix()
        lines.append(f"{name}\0{hashlib.sha256(path.read_bytes()).hexdigest()}\n")
    return hashlib.sha256("".join(sorted(lines)).encode("utf-8")).hexdigest()


def record(root: Path, commit: str) -> dict[str, Any]:
    return {
        "digest": digest(root),
        "files": len(frozen_files(root)),
        "date": datetime.now(UTC).date().isoformat(),
        "commit": commit,
    }


def problems(root: Path) -> list[str]:
    """Why the frozen files are not the released ones. Empty: they are."""
    path = root / RECORD
    if not path.exists():
        return [f"{RECORD} does not exist: nothing was frozen yet"]
    try:
        released = json.loads(path.read_text(encoding="utf-8"))["digest"]
    except (ValueError, KeyError, TypeError):
        return [f"{RECORD} cannot be read"]
    if released != digest(root):
        return ["rules/R*.yml or engine/*.py are not the released ones"]
    return []


def _head(root: Path) -> str:
    """The commit; refused if a frozen file differs from it."""
    git = ["git", "-C", str(root)]
    dirty = subprocess.run(
        [*git, "status", "--porcelain", "--", "rules", "engine"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    if dirty.strip():
        raise SystemExit("rules/ or engine/ have changes that are not committed")
    head = subprocess.run([*git, "rev-parse", "HEAD"], check=True, capture_output=True, text=True)
    return head.stdout.strip()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m evalkit.freeze")
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args(argv)
    if args.check:
        found = problems(ROOT)
        for line in found:
            print(line, file=sys.stderr)
        return CHANGED if found else 0
    if args.write and (ROOT / RECORD).exists():
        print(f"{RECORD} exists: a freeze is made once", file=sys.stderr)
        return CHANGED
    text = json.dumps(record(ROOT, _head(ROOT)), indent=1) + "\n"
    print(text, end="")
    if args.write:
        (ROOT / RECORD).write_text(text, encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
