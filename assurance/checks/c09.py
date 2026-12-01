"""C09: every dependency and image scanned, with a fresh database, and every finding decided."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import replace
from datetime import UTC, date, datetime, timedelta
from typing import Any

import yaml

from assurance import triage
from assurance.findings import Document, Finding, age_days
from assurance.run import Check, Context, NotRun, Outcome, verdict

MAX_DB_DAYS = 7
NOW = datetime(2027, 3, 29, tzinfo=UTC)  # of the planted cases


def too_old(doc: Document, now: datetime) -> bool:
    return age_days(doc, now) > MAX_DB_DAYS


def judge(subject: dict[str, Any]) -> Outcome:
    """`targets` is the scan list, which the inventory is compared with later (rule 6 of 12.2)."""
    targets, docs, now = subject["targets"], subject["docs"], subject["now"]
    with_db = [d for d in docs if d.db_built]
    covered = {d.target for d in with_db} & set(targets)
    absent = sorted(set(targets) - covered)
    if absent:
        return Outcome("error", len(targets), len(covered), (f"not scanned: {', '.join(absent)}",))
    old = sorted(d.name for d in with_db if too_old(d, now))
    if old:
        note = f"database older than {MAX_DB_DAYS} days: {', '.join(old)}"
        return Outcome("error", len(targets), len(covered), (note,))
    problems = triage.triage(docs, subject["decisions"], now.date(), subject["introduced"])
    return verdict(len(targets), len(covered), [*subject["bad"], *problems])


def scan_list(ctx: Context) -> list[str]:
    path = ctx.root / "gov" / "scan-list.yaml"
    return [t["name"] for t in yaml.safe_load(path.read_text(encoding="utf-8"))["targets"]]


def observe(ctx: Context) -> dict[str, Any]:
    if ctx.findings is None or not ctx.findings.is_dir():
        raise NotRun("no findings: the scanner jobs write them")
    raw = yaml.safe_load((ctx.root / "suppressions.yaml").read_text(encoding="utf-8"))
    made, bad = triage.decisions(raw)
    return {
        "targets": scan_list(ctx),
        "docs": triage.read(ctx.findings),
        "now": datetime.fromtimestamp(ctx.now, UTC),
        "decisions": made,
        "bad": bad,
        "introduced": triage.blame(ctx.root),
    }


def clean() -> dict[str, Any]:
    """Three targets, scanned yesterday, nothing found."""
    built = (NOW - timedelta(days=1)).isoformat()
    targets = ["uv.lock", "a2a-app:main", "postgres:18-alpine"]
    docs = [Document(f"d{n}", "x 1", t, "packages", 9, 1, 0, built) for n, t in enumerate(targets)]
    return {
        "targets": targets, "docs": docs, "now": NOW, "decisions": [], "bad": [],
        "introduced": lambda _: date(2027, 1, 1),
    }  # fmt: skip


def with_database_of(days: int) -> dict[str, Any]:
    subject = clean()
    built = (NOW - timedelta(days=days)).isoformat()
    subject["docs"] = [replace(d, db_built=built) for d in subject["docs"]]
    return subject


def with_vulnerable_package() -> dict[str, Any]:
    subject = clean()
    planted = Finding("vulnerability", "GHSA-planted", "pyjwt", "uv.lock", "2.11.0", kev=True)
    subject["docs"][0] = replace(subject["docs"][0], findings=(planted,), written=1)
    return subject


def planted(_: Context) -> Sequence[tuple[str, Any, str]]:
    lost = clean()
    lost["docs"] = lost["docs"][:2]
    return [
        ("a scanner database 60 days old", with_database_of(60), "error"),
        ("one known-vulnerable package, past its deadline", with_vulnerable_package(), "fail"),
        ("an image that was not scanned", lost, "error"),
        ("clean scans", clean(), "pass"),
    ]


CHECKS = [Check("C09", "static", "ci", observe, judge, planted)]
