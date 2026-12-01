"""The one check over all findings: past its deadline without a dated decision means red.

    python -m assurance.triage [--findings findings] [--expect name,name]

Stock scanners inform; this blocks (docs/TESTING.md section 7, docs/GOVERNANCE.md section 5).
"""

from __future__ import annotations

import argparse
import subprocess
import sys
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any

import yaml

from assurance.findings import Document, Finding, NothingScanned, parse
from assurance.gov import EXCEPTION_DAYS, ROOT, Invalid

DECISIONS = ("fix", "accept", "not_affected")
FIELDS = {"finding", "decision", "reason", "owner", "opened", "expires"}
SYSTEM_UPGRADE = 90  # "on system upgrade" means at most this many days


@dataclass(frozen=True)
class Decision:
    finding: str
    decision: str
    reason: str
    owner: str
    opened: date
    expires: date


def allowed_days(finding: Finding) -> int:
    """Rows 9 to 16 of the deadline table (GOVERNANCE 8.3): nothing here is publicly exposed."""
    if finding.kind == "secret":
        return 0
    total = finding.impact != "partial"
    if finding.kev:
        return 3 if finding.automatable and total else 14
    return 60 if finding.automatable else SYSTEM_UPGRADE


def decisions(raw: Any) -> tuple[list[Decision], list[str]]:
    """The entries of suppressions.yaml, and what is wrong with them."""
    good, problems = [], []
    for entry in (raw or {}).get("decisions") or []:
        name = entry.get("finding", "?")
        missing = sorted(k for k in FIELDS if not entry.get(k))
        if missing or set(entry) - FIELDS:
            problems.append(f"suppression {name}: fields {missing or sorted(set(entry) - FIELDS)}")
            continue
        made = Decision(**entry)
        if made.decision not in DECISIONS or type(made.opened) is not date:
            problems.append(f"suppression {name}: decision or date")
        elif type(made.expires) is not date or made.expires < made.opened:
            problems.append(f"suppression {name}: expires")
        elif made.expires - made.opened > timedelta(days=EXCEPTION_DAYS):
            problems.append(f"suppression {name}: more than {EXCEPTION_DAYS} days")
        else:
            good.append(made)
    return good, problems


def triage(
    docs: Sequence[Document],
    made: Sequence[Decision],
    today: date,
    introduced: Callable[[Finding], date],
) -> list[str]:
    """Every problem, as text. The clock of a finding starts when it was both public and here."""
    findings = {f.key: f for doc in docs for f in doc.findings}
    decided = {d.finding: d for d in made}
    problems = [f"suppression {d.finding}: expired {d.expires}" for d in made if d.expires < today]
    problems += [f"suppression {k}: no scanner reports it" for k in decided if k not in findings]
    for key, finding in findings.items():
        decision = decided.get(key)
        if decision is not None and decision.expires >= today:
            continue
        if finding.kind == "secret":
            problems.append(f"{key}: a secret without a decision")
            continue
        start = introduced(finding)
        if finding.published:
            start = max(start, date.fromisoformat(finding.published))
        due = start + timedelta(days=allowed_days(finding))
        if due < today:
            problems.append(f"{key}: due {due}, no dated decision")
    return problems


def blame(root: Path) -> Callable[[Finding], date]:
    """The date of the commit that brought what the finding is about. Unknown counts as long ago."""

    def when(finding: Finding) -> date:
        place = _line_of(root, finding)
        if place is None:
            return date(1970, 1, 1)
        path, line = place
        done = subprocess.run(
            ["git", "-C", str(root), "blame", "--porcelain", "-L", f"{line},{line}", "--", path],
            capture_output=True, text=True, check=False,
        )  # fmt: skip
        for text in done.stdout.splitlines():
            if text.startswith("committer-time "):
                return datetime.fromtimestamp(int(text.split()[1]), UTC).date()
        return date(1970, 1, 1)

    return when


def _line_of(root: Path, finding: Finding) -> tuple[str, int] | None:
    if finding.kind in ("code", "workflow"):
        return (finding.place, max(1, finding.line))
    if finding.target == "uv.lock":
        return _find(root, "uv.lock", f'name = "{finding.place}"', 1)
    # A package of an image: the line that pins the image it came with.
    pinned = "python:3.13-slim@" if finding.target.startswith("a2a-app") else finding.target
    path = "lab/Dockerfile" if finding.target.startswith("a2a-app") else "lab/compose.yaml"
    return _find(root, path, pinned, 0)


def _find(root: Path, path: str, text: str, after: int) -> tuple[str, int] | None:
    lines = (root / path).read_text(encoding="utf-8").splitlines()
    for number, line in enumerate(lines, start=1):
        if text in line:
            return path, min(number + after, len(lines))
    return None


def read(folder: Path) -> list[Document]:
    return [parse(p.read_text(encoding="utf-8")) for p in sorted(folder.rglob("*.json"))]


def check(
    root: Path, folder: Path, expect: Sequence[str], today: date
) -> tuple[list[Document], list[str]]:
    docs = read(folder)
    names = {d.name for d in docs}
    problems = [f"no findings document of {name}" for name in expect if name not in names]
    raw = yaml.safe_load((root / "suppressions.yaml").read_text(encoding="utf-8"))
    made, bad = decisions(raw)
    if not docs:
        problems.append("0 documents read")
    return docs, problems + bad + triage(docs, made, today, blame(root))


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m assurance.triage")
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--findings", type=Path, default=Path("findings"))
    parser.add_argument("--expect", default="", help="names of the documents that must be there")
    args = parser.parse_args(argv)
    expect = [name for name in args.expect.split(",") if name]
    try:
        docs, problems = check(args.root, args.findings, expect, datetime.now(UTC).date())
    except (Invalid, NothingScanned, ValueError, OSError) as error:
        print(error, file=sys.stderr)
        return 65
    read_all, written = sum(len(d.findings) for d in docs), sum(d.written for d in docs)
    for doc in docs:
        print(f"{doc.name}: {doc.tool}, {doc.scanned} {doc.unit}, {doc.written} findings")
    for problem in problems:
        print(problem)
    print(f"{len(docs)} documents, {read_all} of {written} findings read, {len(problems)} problems")
    return 1 if problems or read_all != written else 0


if __name__ == "__main__":
    sys.exit(main())
