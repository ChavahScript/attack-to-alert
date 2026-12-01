"""Running one check: first its planted bad cases, then the real thing (SPEC 12.5).

A check looks (`observe`) and judges (`judge`). The bad cases go through the same `judge`. If one of
them is not caught, the result is `error`, whatever the real answer would have been.
"""

from __future__ import annotations

import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from assurance.gov import ROOT


@dataclass(frozen=True)
class Outcome:
    """What a judge says: what it saw, how much of that it tested, and what was wrong."""

    result: str
    population: int = 0
    tested: int = 0
    notes: tuple[str, ...] = ()


class NotRun(Exception):
    """The check cannot run here: no database, no lab, no scan results."""


@dataclass
class Context:
    """What a check may use. Everything from outside goes through here."""

    root: Path = ROOT
    lab: bool = False
    findings: Path | None = None
    now: int = 0
    folder: Path = field(default_factory=lambda: Path(tempfile.gettempdir()))

    @contextmanager
    def database(self) -> Iterator[tuple[str, dict[str, str]]]:
        """A seeded throwaway database: its admin DSN and the role passwords."""
        import secrets

        import psycopg

        from migrations.apply import create_database, drop_database, open_cluster
        from payables.seed import make_seed, to_sql

        cluster = open_cluster()
        if cluster is None:
            raise NotRun("no database: make dev-up, or A2A_ADMIN_DSN")
        name = f"a2a_assure_{secrets.token_hex(6)}"
        dsn = create_database(cluster[0], name)
        try:
            with psycopg.connect(dsn, autocommit=True) as conn:
                conn.execute(to_sql(make_seed(1)).encode())
            yield dsn, cluster[1]
        finally:
            drop_database(cluster[0], name)

    @contextmanager
    def app(self, **more: Any) -> Iterator[Any]:
        """The application in process on a database of its own."""
        from assurance.probes.api import running
        from migrations.apply import role_dsn

        with self.database() as (admin, passwords), tempfile.TemporaryDirectory() as folder:
            dsn = role_dsn(admin, "payables_app", passwords["payables_app"])
            with running(dsn, Path(folder), **more) as app:
                yield app

    def in_container(self, service: str, script: Path, *args: str) -> str:
        """Pipe a probe into a container of the running lab and return what it printed."""
        if not self.lab:
            raise NotRun("needs the lab, which the owner starts")
        command = [
            "docker", "compose", "-f", "lab/compose.yaml", "-p", "a2a", "--profile", "lab",
            "exec", "-T", service, "python", "-", *args,
        ]  # fmt: skip
        done = subprocess.run(
            command, input=script.read_bytes(), capture_output=True, cwd=self.root, timeout=300,
            check=False,
        )  # fmt: skip
        if done.returncode != 0:
            raise RuntimeError(f"{service}: {done.stderr.decode('utf-8', 'replace')[-300:]}")
        return done.stdout.decode("utf-8")


@dataclass(frozen=True)
class Check:
    """One kind of evidence of one control.

    `planted` gives (name, subject, result that the judge must give). `env` is where it can run:
    `ci` (also anywhere with a database) or `lab`.
    """

    control: str
    kind: str
    env: str
    observe: Callable[[Context], Any]
    judge: Callable[[Any], Outcome]
    planted: Callable[[Context], Sequence[tuple[str, Any, str]]]

    @property
    def name(self) -> str:
        return f"{self.control} {self.kind} {self.env}"


def run(check: Check, ctx: Context) -> Outcome:
    try:
        bad_cases = check.planted(ctx)
        if not bad_cases:
            return Outcome("error", notes=("no planted bad case",))
        for name, subject, want in bad_cases:
            got = check.judge(subject)
            if got.result != want:
                return Outcome("error", notes=(f"planted bad case not caught: {name}",))
        return check.judge(check.observe(ctx))
    except NotRun as reason:
        return Outcome("not_run", notes=(str(reason),))
    except Exception as error:  # a check that breaks has not shown anything
        return Outcome("error", notes=(f"{type(error).__name__}: {error}"[:500],))


def worst(outcomes: Sequence[Outcome]) -> Outcome:
    """One outcome of several parts that must all hold. Nothing is not a pass."""
    order = ("fail", "error", "not_run", "pass")
    if not outcomes:
        return Outcome("not_run", notes=("nothing was looked at",))
    result = min((o.result for o in outcomes), key=order.index)
    first = outcomes[0]
    notes = tuple(n for o in outcomes for n in o.notes)
    return Outcome(result, first.population, first.tested, notes)


def verdict(population: int, tested: int, problems: Sequence[str]) -> Outcome:
    """Pass only if something was looked at and nothing was wrong."""
    if problems:
        return Outcome("fail", population, tested, tuple(problems[:20]))
    if population == 0 or tested == 0:
        return Outcome("error", population, tested, ("nothing was looked at",))
    return Outcome("pass", population, tested)


def named_tests(ctx: Context, ids: Sequence[str]) -> dict[str, dict[str, int]]:
    """Run the tests that carry these ids; for each id how many passed, failed and were skipped.

    In a process of its own and without the repository's cache, so that nothing is written.
    """
    words = {test: f"test_{test.lower().replace('.', '_')}" for test in ids}
    with tempfile.TemporaryDirectory() as folder:
        report = Path(folder) / "report.xml"
        subprocess.run(
            [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "tests",
             "-k", " or ".join(words.values()), "-m", "not lab",
             "--continue-on-collection-errors", f"--junitxml={report}"],
            cwd=ctx.root, capture_output=True, timeout=1800, check=False,
        )  # fmt: skip
        cases = list(ET.parse(report).iter("testcase")) if report.exists() else []  # noqa: S314
    return {test: _counts(cases, word) for test, word in words.items()}


def _counts(cases: Sequence[ET.Element], word: str) -> dict[str, int]:
    count = {"passed": 0, "failed": 0, "skipped": 0}
    for case in cases:
        name = case.get("name", "")
        if not name.startswith(word) or name[len(word) : len(word) + 1].isdigit():
            continue
        bad = case.find("failure") is not None or case.find("error") is not None
        skipped = case.find("skipped") is not None
        count["failed" if bad else "skipped" if skipped else "passed"] += 1
    return count


def judge_tests(counts: dict[str, dict[str, int]]) -> Outcome:
    """Every id has at least one test that passed, none that failed and none that was skipped."""
    failed = [f"{t}: {c['failed']} failed" for t, c in counts.items() if c["failed"]]
    if failed:
        return verdict(len(counts), len(counts), failed)
    absent = [t for t, c in counts.items() if not c["passed"] or c["skipped"]]
    if absent:
        return Outcome("not_run", len(counts), 0, (f"no passing test: {', '.join(absent)}",))
    return verdict(len(counts), len(counts), [])
