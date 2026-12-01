"""`make eval SET=...`: scores, and the gate in front of the outside set (DETECTION 7, step 7).

    uv run python -m evalkit.evaluate --set own                 the score of the detection runs
    uv run python -m evalkit.evaluate --set outside             opens the set, once
    uv run python -m evalkit.evaluate --set outside --score     the score of its runs

Opening: exit code 77, and nothing opened, unless `rules/R*.yml` and `engine/*.py` are the released
ones and every delivered file has its committed hash. Each opening is a line in LOG.md. The runs themselves
are started by the owner (`harness.run`), and scored by `evalkit.score`.
"""

from __future__ import annotations

import argparse
import sys
from datetime import UTC, datetime
from pathlib import Path

from evalkit.freeze import CHANGED
from evalkit.opening import Refused, open_outside
from evalkit.runs import lines, load

ROOT = Path(__file__).resolve().parents[1]
SETS = ("own", "outside")


def main(argv: list[str] | None = None, root: Path = ROOT) -> int:
    parser = argparse.ArgumentParser(prog="python -m evalkit.evaluate")
    parser.add_argument("--set", choices=SETS, required=True)
    parser.add_argument("--score", action="store_true", help="of runs that are there")
    args = parser.parse_args(argv)
    if args.set == "own" or args.score:
        for line in lines(load(root, args.set), args.set):
            print(line)
        return 0
    try:
        files = open_outside(root, datetime.now(UTC).date())
    except Refused as refused:
        print(f"not opened: {refused}", file=sys.stderr)
        return CHANGED
    print(f"opened: {len(files)} files, written to LOG.md")
    for path in files:
        print(path.relative_to(root).as_posix())
    return 0


if __name__ == "__main__":
    sys.exit(main())
