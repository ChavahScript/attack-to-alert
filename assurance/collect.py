"""`make evidence ENV=ci|lab`: run the checks and write evidence (SPEC 12.1, 12.5).

    python -m assurance.collect --env ci [--control C01 ...] [--findings DIR]
    python -m assurance.collect --env lab [--control C02 ...]
    python -m assurance.collect --row RUN --control C01 [--lab] [--out DIR]   SPEC 11.1 step 7

`ci` is written only by a CI run on a clean tree, `lab` only if the running lab, a fixed build,
answered the challenge and the tree is clean. Anything else is `local`, goes to scratch/evidence and
counts for nothing. A row run is started in the tree it is about, writes to results/rows/<run>/ and
never to evidence/.
"""

from __future__ import annotations

import argparse
import importlib
import json
import os
import re
import secrets
import subprocess
import sys
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

from assurance import evidence, gov, inventory
from assurance.evidence import Evidence
from assurance.run import Check, Context, Outcome, judge_tests, named_tests, run, worst
from assurance.status import Status, status

LOCAL = Path("scratch") / "evidence"
_CHALLENGE = """
import http.client, sys
conn = http.client.HTTPConnection("127.0.0.1", 8000, timeout=5)
conn.request("GET", "/lab/challenge?n=" + sys.argv[1])
print(conn.getresponse().read().decode())
"""


@dataclass(frozen=True)
class Place:
    """Where the checks run, decided from facts and not from what was asked for."""

    env: str
    commit: str
    run_url: str = ""
    lab_id: str = ""
    why_local: str = ""


def checks(control: str) -> list[Check]:
    module = importlib.import_module(f"assurance.checks.{control.lower()}")
    return list(module.CHECKS)


def git(root: Path, *args: str) -> str:
    done = subprocess.run(
        ["git", "-C", str(root), *args], capture_output=True, text=True, check=False
    )
    return done.stdout.strip() if done.returncode == 0 else ""


def place(root: Path, wanted: str, environ: dict[str, str], lab: Callable[[], str]) -> Place:
    """`lab` gives the lab id, or an empty text if no fixed lab answered the challenge."""
    commit = git(root, "rev-parse", "HEAD")
    clean = git(root, "status", "--porcelain") == ""
    if wanted == "ci":
        here = environ.get("GITHUB_ACTIONS") == "true" and environ.get("GITHUB_SHA") == commit
        if here and clean:
            url = "/".join(
                (environ["GITHUB_SERVER_URL"], environ["GITHUB_REPOSITORY"], "actions/runs",
                 environ["GITHUB_RUN_ID"])
            )  # fmt: skip
            return Place("ci", commit, url)
        return Place("local", commit, why_local="not a CI run" if not here else "dirty tree")
    lab_id = lab()
    if not lab_id or not clean:
        return Place("local", commit, why_local="dirty tree" if lab_id else "no lab answered")
    return Place("lab", commit, lab_id=lab_id)


def running_lab(root: Path) -> str:
    """The lab id, if the API of the lab knows the lab key and is the fixed build."""
    from payables.challenge import challenge_answer

    state = root / "lab" / "run"
    key, name = state / "secrets" / "lab.key", state / "lab_id"
    if not key.exists() or not name.exists():
        return ""
    compose = ["docker", "compose", "-f", "lab/compose.yaml", "-p", "a2a", "--profile", "lab"]
    nonce = secrets.token_hex(16)
    asked = subprocess.run(
        [*compose, "exec", "-T", "api", "python", "-", nonce], input=_CHALLENGE, cwd=root,
        capture_output=True, text=True, check=False, timeout=30,
    )  # fmt: skip
    if asked.stdout.strip() != challenge_answer(key.read_bytes(), nonce):
        return ""
    build = subprocess.run(
        [*compose, "exec", "-T", "api", "cat", "/app/BUILD"], cwd=root, capture_output=True,
        text=True, check=False, timeout=30,
    )  # fmt: skip
    return name.read_text(encoding="utf-8").strip() if build.stdout == "main" else ""


def outcomes(
    control: gov.ControlFile, ctx: Context, env: str, with_tests: bool = True
) -> dict[str, Outcome]:
    """For each kind one outcome: the checks of this env, in `ci` with the named tests."""
    parts: dict[str, list[Outcome]] = {}
    for check in checks(control.id):
        if check.env == env:
            parts.setdefault(check.kind, []).append(run(check, ctx))
    if env == "ci" and with_tests and parts:
        kind = "behaviour" if "behaviour" in parts else next(iter(parts))
        ids = [t for t in control.tests if t not in LAB_TESTS]
        parts[kind].append(judge_tests(named_tests(ctx, ids)))
    return {kind: worst(found) for kind, found in parts.items()}


LAB_TESTS = {"T6.17", "T6.18", "T6.19"}


def record(
    control: gov.ControlFile, kind: str, outcome: Outcome, where: Place, digest: str, at: int
) -> Evidence:
    name = f"{control.id}-{kind}-{where.env}-{at}-{where.commit[:7]}"
    return Evidence(
        name, control.id, kind, outcome.result, at, digest, outcome.population, outcome.tested,
        0, where.env, where.commit, where.run_url, (), outcome.notes,
    )  # fmt: skip


def collect(
    names: Sequence[str], ctx: Context, where: Place, out: Path, wanted: str, now: Callable[[], int]
) -> list[Evidence]:
    """Run and write. The digest is of the files as they were before the checks ran."""
    known = gov.controls(ctx.root)
    made = []
    for name in names or list(known):
        control = known[name]
        if not names and control.env != wanted and wanted == "lab":
            continue
        digest = evidence.digest(ctx.root, control.paths, where.lab_id)
        for kind, outcome in outcomes(control, ctx, wanted).items():
            item = record(control, kind, outcome, where, digest, now())
            evidence.write(out, item)
            made.append(item)
            note = f": {outcome.notes[0]}" if outcome.notes else ""
            print(
                f"{name} {kind} {where.env}: {outcome.result},"
                f" {outcome.tested} of {outcome.population}{note}",
                flush=True,
            )
    return made


def row(
    names: Sequence[str], ctx: Context, folder: Path, now: Callable[[], int], lab_id: str = ""
) -> dict[str, Any]:
    """The checks of a row run: which kinds turned red, and the status after they ran.

    Records are made for this build only and kept in `folder`. A kind is red when its result is not
    `pass`; inventory is red when rule 5 or 6 of SPEC 12.2 fires (SPEC 11.4).
    """
    known, out = gov.controls(ctx.root), {}
    for name in names:
        control = known[name]
        env = control.env
        digest = evidence.digest(ctx.root, control.paths, lab_id if env == "lab" else "")
        where = Place(env, git(ctx.root, "rev-parse", "HEAD") or "0" * 40, "https://none.invalid/")
        kinds: dict[str, str] = {}
        records = []
        for place_ in ("ci", "lab") if env == "lab" else ("ci",):
            for kind, outcome in outcomes(control, ctx, place_).items():
                item = record(control, kind, outcome, replace(where, env=place_), digest, now())
                evidence.write(folder, item)
                records.append(item.record())
                order = ("fail", "error", "not_run", "pass")
                before = kinds.get(kind, "pass")
                kinds[kind] = min(before, outcome.result, key=order.index)
        population = inventory.population(ctx.root, control) or 0
        seen = status(control.rule, records, now(), digest, env, population)
        red = sorted(kind for kind, result in kinds.items() if result != "pass")
        if seen in (Status.NO_POPULATION, Status.PARTIAL):
            red.append("inventory")
        out[name] = {"red": red, "status": str(seen), "checks": 1, "kinds": kinds}
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "evidence.json").write_text(json.dumps(out, indent=1, sort_keys=True) + "\n")
    return out


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m assurance.collect", description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--env", choices=("ci", "lab"))
    group.add_argument("--row", help="run name; writes to results/rows/<run>/")
    parser.add_argument("--control", action="append", default=[])
    parser.add_argument("--root", type=Path, default=gov.ROOT)
    parser.add_argument("--findings", type=Path)
    parser.add_argument("--out", type=Path)
    parser.add_argument("--lab", action="store_true", help="with --row: the lab is running")
    args = parser.parse_args(argv)
    known = gov.controls(args.root)
    if unknown := sorted(set(args.control) - set(known)):
        print(f"no such control: {', '.join(unknown)}", file=sys.stderr)
        return 2
    ctx = Context(root=args.root, findings=args.findings, now=int(time.time()))
    now = lambda: int(time.time())  # noqa: E731
    if args.row:
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", args.row) or not args.control:
            print("--row needs a run name and --control", file=sys.stderr)
            return 2
        ctx.lab = args.lab
        folder = args.out or gov.ROOT / "results" / "rows" / args.row
        print(json.dumps(row(args.control, ctx, folder, now), indent=1, sort_keys=True))
        return 0
    where = place(args.root, args.env, dict(os.environ), lambda: running_lab(args.root))
    ctx.lab = where.env == "lab"
    out = args.out or args.root / ("evidence" if where.env != "local" else LOCAL)
    if where.why_local:
        print(f"{where.why_local}: env is `local`, which never counts")
    print(f"{len(known)} controls")
    made = collect(args.control, ctx, where, out, args.env, now)
    counted = [e for e in made if known[e.control].env == args.env]
    bad = [e for e in counted if e.result in ("fail", "error")]
    absent = [e for e in counted if e.result == "not_run"]
    print(f"{len(made)} records, {len(bad)} failed or in error, {len(absent)} not run")
    if not made:
        return 1
    return 1 if bad or (absent and where.env != "local") else 0


if __name__ == "__main__":
    sys.exit(main())
