"""`make loc`: lines of the modules of SPEC 1.3 against their size guides.

A line counts if it is neither blank nor only a comment. The guide is a guide: plus or minus 25
percent. Only a module outside it is marked, and nothing fails.
"""

from __future__ import annotations

import sys
from pathlib import Path

GUIDES: tuple[tuple[str, str, int], ...] = (
    ("Rules-of-engagement guard", "roe/guard.py", 70),
    ("Boot interlock and compose lint", "lab/interlock.py", 60),
    ("Token verifier", "payables/tokens.py", 60),
    ("Authorization", "payables/authz.py", 100),
    ("Oracle", "engine/oracle.py", 30),
    ("Windows", "engine/window.py", 100),
    ("Absence and silence", "engine/absence.py", 30),
    ("Matcher", "engine/match.py", 70),
    ("Condition parser", "engine/cond.py", 40),
    ("Score", "evalkit/score.py", 75),
    ("Status", "assurance/status.py", 50),
    ("Residual risk", "assurance/residual.py", 20),
    ("Trace", "assurance/trace.py", 25),
)
GLOBS: tuple[tuple[str, str, int], ...] = (
    ("Security tests", "tests/security/*.py", 120),
    ("Engine part", "engine/*.py", 300),
)


def count(text: str) -> int:
    lines = (line.strip() for line in text.splitlines())
    return sum(1 for line in lines if line and not line.startswith("#"))


def changed(text: str) -> int:
    """Changed lines of a patch: added and removed ones, without the file headers."""
    return sum(
        1
        for line in text.splitlines()
        if line.startswith(("+", "-")) and not line.startswith(("+++", "---"))
    )


def note(lines: int, guide: int) -> str:
    return "" if abs(lines - guide) * 4 <= guide else "outside the guide"


def main() -> int:
    root = Path(__file__).resolve().parents[1]
    total = 0
    for name, path, guide in GUIDES:
        file = root / path
        if not file.exists():
            print(f"{path:28} {'-':>5} {guide:>5}  {name}: not built yet")
            continue
        lines = count(file.read_text(encoding="utf-8"))
        total += lines
        print(f"{path:28} {lines:>5} {guide:>5}  {name} {note(lines, guide)}".rstrip())
    for name, pattern, guide in GLOBS:
        lines = sum(count(f.read_text(encoding="utf-8")) for f in sorted(root.glob(pattern)))
        print(f"{pattern:28} {lines:>5} {guide:>5}  {name}")
    patches = sum(changed(f.read_text(encoding="utf-8")) for f in sorted(root.glob("weak/*.patch")))
    print(f"{'weak/*.patch':28} {patches:>5} {50:>5}  Weakness patches, changed lines")
    print(f"{'sum of the single modules':28} {total:>5}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
