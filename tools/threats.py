"""`make threats`: counts the rows of the threat model and checks that each named test exists."""

from __future__ import annotations

import ast
import re
import sys
from collections import Counter
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parents[1]
STRIDE = "STRIDE"


def existing_tests(root: Path) -> set[str]:
    """Every id `Tn.nn` for which a test function stands under `tests/`."""
    found = set()
    for path in (root / "tests").rglob("test_*.py"):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.FunctionDef):
                match = re.match(r"test_t(\d+)_(\d{2})", node.name)
                if match:
                    found.add(f"T{match[1]}.{match[2]}")
    return found


def rows(root: Path) -> list[dict[str, Any]]:
    text = (root / "gov" / "threats.yaml").read_text(encoding="utf-8")
    return list(yaml.safe_load(text)["threats"])


def letters(listed: Sequence[dict[str, Any]]) -> dict[str, int]:
    count = Counter(letter for row in listed for letter in row["stride"])
    return {letter: count[letter] for letter in STRIDE}


def problems(root: Path) -> list[str]:
    listed, have = rows(root), existing_tests(root)
    out = [f"{r['id']}: no test" for r in listed if not r["tests"]]
    out += [f"{r['id']}: {t} does not exist" for r in listed for t in r["tests"] if t not in have]
    text = (root / "docs" / "THREAT-MODEL.md").read_text(encoding="utf-8")
    said = re.search(r"^(\d+) rows\. STRIDE letters covered: (.*?) \(", text, re.MULTILINE)
    if said is None:
        return [*out, "docs/THREAT-MODEL.md: no count"]
    numbers = {a: int(b) for a, b in re.findall(r"([A-Z]) (\d+)", said[2])}
    if (int(said[1]), numbers) != (len(listed), letters(listed)):
        out.append(f"docs/THREAT-MODEL.md counts {said[0]}…, it is {len(listed)} {letters(listed)}")
    return out


def main() -> int:
    found = problems(ROOT)
    for line in found:
        print(line)
    listed = rows(ROOT)
    shown = ", ".join(f"{k} {v}" for k, v in letters(listed).items())
    print(f"{len(listed)} rows; {shown}; {len(found)} problems")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
