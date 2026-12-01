"""`make rules-check`: 12 rules, 24 fixtures, their late variants, identifiers in force.

The counts are printed first and asked for, so that a check over nothing fails.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

from engine.load import load_rules
from tools import verify_sources

ROOT = Path(__file__).resolve().parents[1]
RULES, FIXTURES = 12, 24


def identifiers(root: Path) -> list[str]:
    """ATT&CK, SP 800-53 and CSF identifiers in `rules/` that are unknown or no longer in force."""
    catalogs = verify_sources._catalogs(root, verify_sources.load(root))
    if catalogs.techniques is None:
        return ["the ATT&CK catalog is not here: make verify-sources fetches it"]
    found: list[str] = []
    for path in sorted((root / "rules").rglob("*")):
        if path.is_file():
            name = path.relative_to(root).as_posix()
            text = path.read_text(encoding="utf-8")
            found += verify_sources._in_text(name, text, catalogs)
    return found


def main() -> int:
    rules, refused = load_rules(ROOT / "rules")
    fixtures = list((ROOT / "rules" / "fixtures").glob("R??.t[pn].jsonl"))
    print(f"{len(rules)} rules, {len(refused)} refused, {len(fixtures)} fixtures")
    wrong = [f"refused: {line}" for line in refused]
    if (len(rules), len(fixtures)) != (RULES, FIXTURES):
        wrong.append(f"expected {RULES} rules and {FIXTURES} fixtures")
    wrong += identifiers(ROOT)
    for line in wrong:
        print(line)
    sys.stdout.flush()
    tests = [sys.executable, "-m", "pytest", "-q", "tests/rules", "tests/engine/test_load.py"]
    done = subprocess.run(tests, cwd=ROOT, check=False)
    return 1 if wrong or done.returncode else 0


if __name__ == "__main__":
    sys.exit(main())
