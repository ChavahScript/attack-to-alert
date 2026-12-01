"""`make kill-matrix`: every planted weakness must be killed by a test that names it (SPEC 8.3).

    python -m tools.kill_matrix [--only W01,W10] [--out results/kill-matrix.csv] [--jobs 3]

For each patch of `weak/meta.yaml`: a copy of the committed tree in a temporary folder, the patch,
and `tests/security` with the named tests of `tests/assurance`, in process on databases that the run
makes and drops itself. A plugin keeps every Python socket from binding or connecting, so nothing
listens. The copy is deleted. The same run on the copy without a patch must be green.

A test "died" when it ran and failed. A test that could not run is an error and kills nothing.
Exit codes: 0 all killed, 1 not, 2 wrong arguments, 65 invalid input, 69 no database.
"""

from __future__ import annotations

import argparse
import csv
import io
import os
import re
import subprocess
import sys
import tarfile
import tempfile
import xml.etree.ElementTree as ET
from collections import defaultdict
from collections.abc import Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import psycopg
import yaml

from migrations.apply import DEV_SECRETS, open_cluster

ROOT = Path(__file__).resolve().parents[1]
META = ROOT / "weak" / "meta.yaml"
OUT = ROOT / "results" / "kill-matrix.csv"
BASELINE = "none"
DIED, SURVIVED, SKIPPED, ERROR = "died", "survived", "skipped", "error"
RANK = {ERROR: 3, DIED: 2, SURVIVED: 1, SKIPPED: 0}
TIMEOUT = 900
PREFIX = "a2a-kill-"
COLUMNS = ("patch", "test", "result", "named")
TEST_ID = re.compile(r"t(\d)[._]?(\d\d)", re.IGNORECASE)


@dataclass(frozen=True)
class Patch:
    id: str
    file: Path
    killers: tuple[str, ...]


@dataclass
class Run:
    """Result of one tree: the worst result of each test function over its parameters."""

    patch: str
    results: dict[str, str] = field(default_factory=dict)
    problem: str = ""

    def killed_by(self, killer: str) -> bool:
        return any(r == DIED for t, r in self.results.items() if test_id(t) == killer)


def test_id(name: str) -> str:
    """`tests/security/test_killers.py::test_t3_01_...` is T3.01; a test without a number is ''."""
    found = TEST_ID.search(name.rpartition("::")[2])
    return f"T{found.group(1)}.{found.group(2)}" if found else ""


def load_patches(meta: Path = META, folder: Path = ROOT / "weak") -> list[Patch]:
    data = yaml.safe_load(meta.read_text(encoding="utf-8"))
    found = []
    for name, entry in data["patches"].items():
        if not entry["killers"]:
            raise ValueError(f"{name} names no killer")
        sub = folder / "heldout" if entry.get("set") == "heldout" else folder
        found.append(Patch(name, sub / f"{name}.patch", tuple(entry["killers"])))
    return found


def heldout_patches() -> list[Patch]:
    """Delivered held-out patches of the tree. They name no killer: any frozen test may notice."""
    from harness.heldout import CLASSES, delivered

    found = delivered()["patches"]
    return [
        Patch(name, Path(entry["path"]), ())
        for name, entry in found.items()
        if CLASSES[name.partition(".")[0]] != "F5"  # a check, not the code
    ]


def export(commit: str, target: Path) -> None:
    """The committed tree, so that the result belongs to a commit."""
    data = subprocess.run(
        ["git", "-C", str(ROOT), "archive", "--format=tar", commit], check=True, capture_output=True
    ).stdout
    with tarfile.open(fileobj=io.BytesIO(data)) as tar:
        tar.extractall(target, filter="data")


def apply(patch: Path, tree: Path) -> None:
    """Check first, then apply. The tree is no repository, and none above it counts."""
    env = {**os.environ, "GIT_CEILING_DIRECTORIES": str(tree.parent)}
    for check in (["--check"], []):
        subprocess.run(
            ["git", "apply", *check, str(patch)], cwd=tree, check=True, capture_output=True, env=env
        )


def environment(tree: Path) -> dict[str, str]:
    keep = ("PATH", "HOME", "TMPDIR", "LANG", "LC_ALL", "A2A_ADMIN_DSN", "VIRTUAL_ENV")
    env = {k: os.environ[k] for k in keep if k in os.environ}
    if "A2A_ADMIN_DSN" not in env:
        # The development database: the fixtures find its passwords where they always are.
        secrets = tree / "lab" / "run" / "dev" / "secrets"
        secrets.parent.mkdir(parents=True, exist_ok=True)
        secrets.symlink_to(DEV_SECRETS, target_is_directory=True)
    return env | {"PYTHONDONTWRITEBYTECODE": "1"}


def pytest_run(tree: Path, env: Mapping[str, str], arguments: Sequence[str]) -> dict[str, str]:
    report = tree / "junit.xml"
    report.unlink(missing_ok=True)
    done = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-p", "tools.no_listen", "-p", "no:cacheprovider",
         f"--junitxml={report}", "-o", "junit_family=xunit1", *arguments],
        cwd=tree, env=dict(env), capture_output=True, text=True, timeout=TIMEOUT, check=False,
    )  # fmt: skip
    if done.returncode not in (0, 1, 5) or not report.exists():
        raise RuntimeError(f"pytest ended with {done.returncode}: {done.stdout[-600:]}")
    return read_report(report.read_text(encoding="utf-8"))


def read_report(text: str) -> dict[str, str]:
    """Worst result of each test function. `junit_family=xunit1` gives each case its file."""
    worst: dict[str, str] = {}
    for case in ET.fromstring(text).iter("testcase"):  # noqa: S314 - written by our own pytest
        name = (
            f"{case.get('file') or case.get('classname')}::{(case.get('name') or '').split('[')[0]}"
        )
        result = SURVIVED
        for tag, value in (("skipped", SKIPPED), ("failure", DIED), ("error", ERROR)):
            if case.find(tag) is not None:
                result = value
        if name not in worst or RANK[result] > RANK[worst[name]]:
            worst[name] = result
    return worst


def run_tree(commit: str, patch: Patch | None, killers: set[str]) -> Run:
    run = Run(patch.id if patch else BASELINE)
    with tempfile.TemporaryDirectory(prefix=PREFIX) as folder:
        tree = Path(folder).resolve()
        export(commit, tree)
        try:
            if patch is not None:
                apply(patch.file, tree)
            env = environment(tree)
            marks = ("-m", "(unit or db) and not slow")
            run.results = pytest_run(tree, env, ("tests/security", *marks))
            later = sorted(k for k in killers if not k.startswith("T3"))
            if later and (tree / "tests" / "assurance").is_dir():
                wanted = " or ".join(k.lower().replace(".", "_") for k in later)
                found = pytest_run(tree, env, ("tests/assurance", *marks, "-k", wanted))
                run.results |= {t: r for t, r in found.items() if test_id(t) in killers}
        except subprocess.CalledProcessError as error:
            run.problem = f"the patch does not apply: {error.stderr.decode()[:300].strip()}"
        except (RuntimeError, subprocess.TimeoutExpired) as error:
            run.problem = str(error)[:700]
    return run


def verdict(patches: Sequence[Patch], runs: Mapping[str, Run]) -> list[str]:
    """Everything that is not as it must be. Empty means: every weakness is killed by its test."""
    faults = []
    base = runs[BASELINE]
    if base.problem:
        faults.append(f"main: {base.problem}")
    for test, result in sorted(base.results.items()):
        if result in (DIED, ERROR):
            faults.append(f"main: {test} {result}")
    known = {test_id(t) for t, r in base.results.items() if r == SURVIVED}
    for patch in patches:
        run = runs[patch.id]
        if run.problem:
            faults.append(f"{patch.id}: {run.problem}")
            continue
        faults += [f"{patch.id}: {t} error" for t, r in sorted(run.results.items()) if r == ERROR]
        for killer in patch.killers:
            if killer not in known:
                faults.append(f"{patch.id}: {killer} does not exist or does not pass on main")
            elif not run.killed_by(killer):
                faults.append(f"{patch.id}: {killer} does not die")
    return faults


def table(patches: Sequence[Patch], runs: Mapping[str, Run]) -> list[dict[str, str]]:
    """One line for each patch and each numbered killer, and for every other test that died."""
    named = {k for p in patches for k in p.killers}
    lines = []
    for name, killers in [(BASELINE, ()), *((p.id, p.killers) for p in patches)]:
        for test, result in sorted(runs[name].results.items()):
            number = test_id(test)
            if number in named or result in (DIED, ERROR):
                lines.append(
                    {"patch": name, "test": test, "result": result,
                     "named": "yes" if number in killers else "no"}
                )  # fmt: skip
    return lines


def write(path: Path, lines: Sequence[dict[str, str]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as file:
        out = csv.DictWriter(file, COLUMNS, lineterminator="\n")
        out.writeheader()
        out.writerows(lines)


def fingerprint(admin_dsn: str) -> dict[str, Any]:
    """What a kill matrix must leave as it was: databases, roles, and the development tables.

    Tables that the running API writes by itself (events, sessions) are left out.
    """
    state: dict[str, Any] = {}
    with psycopg.connect(admin_dsn, autocommit=True) as conn:
        names = {r[0] for r in conn.execute("SELECT datname FROM pg_database").fetchall()}
        state["databases"] = names
        state["roles"] = conn.execute(
            "SELECT rolname, rolsuper, rolbypassrls, rolcanlogin FROM pg_roles"
            " WHERE rolname !~ '^pg_' ORDER BY 1"
        ).fetchall()
    if "payables" in names:
        dsn = psycopg.conninfo.make_conninfo(admin_dsn, dbname="payables")
        with psycopg.connect(dsn, autocommit=True) as conn:
            for name in ("app_user", "vendor", "invoice", "attachment", "bank_change"):
                found = conn.execute(
                    f"SELECT count(*), md5(coalesce(string_agg(t::text, '|' ORDER BY t::text), ''))"  # noqa: S608
                    f" FROM {name} t"
                ).fetchone()
                state[name] = found
            state["grants"] = conn.execute(
                "SELECT relname, relacl::text, relrowsecurity, relforcerowsecurity FROM pg_class"
                " WHERE relnamespace = 'public'::regnamespace ORDER BY 1"
            ).fetchall()
    return state


def left_behind(before: Mapping[str, Any], after: Mapping[str, Any]) -> list[str]:
    faults = []
    if new := sorted(after["databases"] - before["databases"]):
        faults.append(f"databases left behind (or another test run is active): {', '.join(new)}")
    for key in sorted(set(before) | set(after)):
        if key != "databases" and before.get(key) != after.get(key):
            faults.append(f"changed by the run: {key}")
    return faults


def copies() -> set[str]:
    return {p.name for p in Path(tempfile.gettempdir()).glob(f"{PREFIX}*")}


def noticed(patches: Sequence[Patch], runs: Mapping[str, Run]) -> str:
    """For held-out faults: killed by any of the frozen tests."""
    dead = [p.id for p in patches if DIED in runs[p.id].results.values()]
    return f"{len(dead)} of {len(patches)} held-out code faults killed by the frozen tests: {dead}"


def summary(patches: Sequence[Patch], runs: Mapping[str, Run]) -> str:
    killed: defaultdict[bool, list[str]] = defaultdict(list)
    for patch in patches:
        killed[all(runs[patch.id].killed_by(k) for k in patch.killers)].append(patch.id)
    text = f"{len(killed[True])} of {len(patches)} patches killed by their named tests"
    return text + (f"; not killed: {', '.join(killed[False])}" if killed[False] else "")


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m tools.kill_matrix", description=__doc__)
    parser.add_argument("--only", default="", help="patch ids, joined by commas")
    parser.add_argument("--out", type=Path, default=OUT)
    parser.add_argument("--jobs", type=int, default=3)
    parser.add_argument("--commit", default="HEAD")
    parser.add_argument("--heldout", action="store_true", help="the delivered held-out patches")
    args = parser.parse_args(argv)
    if args.heldout and args.out == OUT:
        args.out = OUT.with_name("kill-heldout.csv")
    try:
        patches = heldout_patches() if args.heldout else load_patches()
    except (OSError, ValueError, KeyError, TypeError, yaml.YAMLError) as error:
        print(f"weak/meta.yaml: {error}", file=sys.stderr)
        return 65
    wanted = [x for x in args.only.split(",") if x]
    if unknown := sorted(set(wanted) - {p.id for p in patches}):
        print(f"no such patch: {', '.join(unknown)}", file=sys.stderr)
        return 2
    patches = [p for p in patches if not wanted or p.id in wanted]
    if not patches:
        print("no patch: nothing was delivered, or not read by the owner yet", file=sys.stderr)
        return 65
    cluster = open_cluster()
    if cluster is None:
        print("no database: make dev-up, or set A2A_ADMIN_DSN", file=sys.stderr)
        return 69
    commit = subprocess.run(
        ["git", "-C", str(ROOT), "rev-parse", args.commit], check=True, capture_output=True,
        text=True,
    ).stdout.strip()  # fmt: skip
    killers = {k for p in patches for k in p.killers}
    before, here = fingerprint(cluster[0]), copies()
    work: list[Patch | None] = [None, *patches]
    with ThreadPoolExecutor(max(1, min(args.jobs, 4))) as pool:
        done = list(pool.map(lambda p: run_tree(commit, p, killers), work))
    runs = {run.patch: run for run in done}
    faults = verdict(patches, runs) + left_behind(before, fingerprint(cluster[0]))
    faults += [f"temporary copy left: {name}" for name in sorted(copies() - here)]
    write(args.out, table(patches, runs))
    for fault in faults:
        print(fault, file=sys.stderr)
    tests = len(runs[BASELINE].results)
    print(f"commit {commit[:12]}, {tests} test functions on each tree")
    print(noticed(patches, runs) if args.heldout else summary(patches, runs))
    return 1 if faults else 0


if __name__ == "__main__":
    sys.exit(main())
