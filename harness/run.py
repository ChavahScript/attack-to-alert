"""`make run S=S01a ROW=C01.F1 SEED=11`: one run (SPEC 11.1), started by the owner at a terminal.

Starts the lab, drives people and attack through the guard, asks the witness for the truth, contains
at the first correct alert, probes, stops the lab. What was measured goes to `results/rows/<run>/`.
"""

from __future__ import annotations

import argparse
import json
import secrets
import subprocess
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

from evalkit.opening import not_opened
from evalkit.score import LEVELS, first_hit, hit, start
from harness.gate import refuse_unless_owner
from harness.heldout import REFUSED, why_closed
from harness.host import (
    ROOT,
    Host,
    HostError,
    database_ready,
    patch_file,
    python,
    read_meta,
)
from scenarios.model import split_attack
from scenarios.outside import GOALS
from scenarios.steps import ATTACKS, PEOPLE, TWINS

WARM_UP, AFTER_END, PROBE_WAIT = 120, 90, 330
MOST_SKEW = 500  # ms
RESULTS = ROOT / "results" / "rows"
OUTSIDE = ROOT / "data" / "outside"
CHECKS = ROOT / "assurance" / "collect.py"
CATALOG = (
    "psql", "-U", "postgres", "-d", "payables", "-At", "-c",
    "SELECT rolname, rolsuper, rolbypassrls, rolcanlogin FROM pg_roles ORDER BY 1",
)  # fmt: skip
OFF, TWIN, LOOKALIKE = "off", "twin", "lookalike"
NOTHING: Mapping[str, Any] = {"control": "none", "class": "none", "build": [], "drift": "none"}


@dataclass(frozen=True)
class Spec:
    """One run. `kind`: the row's own build, the same attack on `main`, or the benign look-alike."""

    run: str
    row: str
    control: str
    attack: str
    seed: int
    kind: str
    build: tuple[str, ...] = ()
    drift: str = "none"
    names: tuple[str, ...] = ()
    silent_refusal: str = "rls"
    controls: tuple[str, ...] = ()  # whose checks run against this build
    without_code: bool = False
    drawn: bool = False
    outside: str = ""  # O1 to O6: that list in place of the own attack's requests

    @property
    def weak(self) -> bool:
        return self.kind == OFF and bool(self.build)

    @property
    def build_name(self) -> str:
        return f"weak:{self.row}" if self.weak else "main"

    @property
    def action(self) -> str:
        return "HEALTH" if self.kind == LOOKALIKE else split_attack(self.attack)[0]


def resolve(asked: str, of_row: str) -> str:
    """`S01` means the row's own variant, or the only one. The row's attack if nothing is asked."""
    name = asked or of_row
    if name in ATTACKS:
        return name
    if of_row in ATTACKS and of_row.startswith(name):
        return of_row
    raise KeyError(f"say which variant: {name or 'no scenario'}")


def make_spec(
    meta: Mapping[str, Any], row: str, seed: int, kind: str, attack: str = "", drawn: bool = False
) -> Spec:
    entry = meta["rows"].get(row) if row else NOTHING
    if entry is None:
        raise KeyError(f"no row {row} in weak/meta.yaml")
    attack = resolve(attack, entry["scenario"] if row else "")
    parts = [meta["patches"][p] for p in entry["build"]]
    if entry["drift"] != "none":
        parts.append(meta["drifts"][entry["drift"]])
    off = kind == OFF
    return Spec(
        run=f"{row or 'main'}-{kind}-{seed}-{secrets.token_hex(3)}",
        row=row or "main",
        control=entry["control"],
        attack=attack,
        seed=seed,
        kind=kind,
        build=tuple(entry["build"]) if off else (),
        drift=entry["drift"] if off else "none",
        names=tuple(dict.fromkeys(n for p in parts for n in p["names"])) if off else (),
        silent_refusal=next((p["silent_refusal"] for p in parts if "silent_refusal" in p), "rls")
        if off
        else "rls",
        controls=_controls(meta, entry) if off else _all_controls(meta, attack),
        without_code=bool(entry.get("without_code", False)) and off,
        drawn=drawn,
    )


def _controls(meta: Mapping[str, Any], entry: Mapping[str, Any]) -> tuple[str, ...]:
    """The row's control; for the pair, the controls of its two off-ways."""
    if entry["control"] != "none":
        return (entry["control"],)
    ways = {*entry["build"], entry["drift"]}
    rows = [r for r in meta["rows"].values() if r["control"] != "none"]
    return tuple(
        sorted({r["control"] for r in rows if ways & {*r["build"], r["drift"]} - {"none"}})
    )


def _all_controls(meta: Mapping[str, Any], attack: str) -> tuple[str, ...]:
    """Rows with one attack share their twins, so a twin runs the checks of all their controls."""
    rows = [r for r in meta["rows"].values() if r["scenario"] == attack]
    return tuple(sorted({c for r in rows for c in _controls(meta, r)}))


class Run:
    def __init__(self, host: Host, spec: Spec, meta: Mapping[str, Any]) -> None:
        self.host, self.spec, self.meta = host, spec, meta
        self.t_start = self.t_off = 0
        self.contained: dict[str, Any] = {}
        self.people: Any = None
        self.trouble = ""
        self.without_code_accepted: bool | None = None

    def play(self) -> dict[str, Any]:
        """The whole run. The lab goes down whatever happens, and a drift is undone first."""
        host, spec = self.host, self.spec
        host.script("lab_up.sh", *([spec.row] if spec.weak else []))
        try:
            return self._play()
        finally:
            host.script("lab_down.sh")

    def _play(self) -> dict[str, Any]:
        host, spec = self.host, self.spec
        self._guard("HEALTH")
        self._same_clock()
        self.people = host.start(
            PEOPLE, *python("harness.people", "row", "--run", spec.run, "--seed", str(spec.seed))
        )
        self.t_start = self.t_off = host.now_ms()
        host.wait(WARM_UP)
        before = self._fingerprint()
        try:
            if spec.drift != "none":
                self._drift("do")
                self.t_off = host.now_ms()
            result = self._attack()
        finally:
            self._stop_people()
            if spec.drift != "none":
                self._drift("undo")
        result["undo_clean"] = self._fingerprint() == before
        return result

    def _attack(self) -> dict[str, Any]:
        host, spec = self.host, self.spec
        self._phase_now("open", PEOPLE)
        marker = host.record(spec.run)["marker"]
        if spec.outside:
            text = (OUTSIDE / f"{spec.outside}.jsonl").read_text(encoding="utf-8")
            host.put(spec.run, "outside.jsonl", text)
        self._witness("before", {"marker": marker})
        plan = (TWINS if spec.kind == LOOKALIKE else ATTACKS)[spec.attack]
        for number, part in enumerate(plan):
            if number and spec.attack.startswith("S06") and spec.kind != LOOKALIKE:
                self._in_api()
            self._phase(part.name, part.container)
        if spec.kind == LOOKALIKE and spec.attack.startswith("S06"):
            self._planned_restart()
        ended = host.now_ms()
        while host.now_ms() - ended < AFTER_END * 1000:
            self._contain_if_found()
            host.wait(1)
        truth = self._truth(draft=False)
        result = self._result(truth)
        # Before the checks: one of them pauses the API, and a guard that is asked meanwhile would
        # log `challenge_failed`, which means stop (RULES-OF-ENGAGEMENT section 8).
        self._stop_people()
        if self.trouble:
            result |= {"outcome": "failed", "error": self.trouble}
        if spec.controls and spec.kind != LOOKALIKE and CHECKS.exists():
            patches = [patch_file(self.meta, p) for p in spec.build]
            result["evidence"] = host.checks(spec.run, spec.controls, patches, RESULTS / spec.run)
        return result

    def _same_clock(self) -> None:
        """When a drift happened is read here, when an alert opened there. A virtual machine whose
        clock lags after a sleep would make a right alert look early."""
        before = self.host.now_ms()
        there = int(self.host.inside(PEOPLE, *python("harness.clock")))
        after = self.host.now_ms()
        if not before - MOST_SKEW <= there <= after + MOST_SKEW:
            off = there - after
            raise HostError(f"the containers' clock is {off} ms off: restart Docker and", 75)

    def _stop_people(self) -> None:
        """Ends the benign traffic, once. Traffic that ended by itself makes the run void."""
        people, self.people = self.people, None
        if people is None:
            return
        early = people.poll() is not None
        self.host.flag(self.spec.run, "people.stop")
        try:
            code = people.wait(timeout=60)
        except subprocess.TimeoutExpired:
            self.trouble = "the benign traffic did not stop"
            return
        if early or code:
            self.trouble = f"the benign traffic ended early or met errors (exit code {code})"

    def _phase_now(self, name: str, container: str) -> None:
        self.host.inside(container, *self._command(name), quiet=True)

    def _phase(self, name: str, container: str) -> None:
        """One phase in the background, while alerts are watched."""
        process = self.host.start(container, *self._command(name))
        while process.poll() is None:
            self._contain_if_found()
            self.host.wait(1)

    def _command(self, name: str) -> Sequence[str]:
        spec = self.spec
        drawn = [*(["--drawn"] if spec.drawn else [])]
        drawn += ["--outside", spec.outside] if spec.outside else []
        return python("harness.attack", "--attack", spec.attack, "--phase", name,
                      "--run", spec.run, "--seed", str(spec.seed), *drawn)  # fmt: skip

    def _guard(self, action: str) -> None:
        """Ask inside the harness container. Anything but allowed ends the run (SPEC 3.5)."""
        self.host.inside(PEOPLE, *python("roe.client", "--run", self.spec.run, "--action", action))

    def _in_api(self) -> None:
        """S06: in the container that answered the challenge, with its own database password."""
        host, spec = self.host, self.spec
        self._guard("S06")
        record = host.record(spec.run)
        orders = {
            "variant": split_attack(spec.attack)[1],
            "request_ids": record["extra"].get("logged", []),
            "last": record["knobs"]["last"],
        }
        at = host.now_ms()
        answer = host.inside(
            "api", *python("scenarios.steps.in_api"), text=json.dumps(orders), quiet=True
        )
        if answer.strip():
            record["extra"]["in_api"] = {**json.loads(answer), "at": at}
            host.save_record(spec.run, record)

    def _planned_restart(self) -> None:
        self._guard("HEALTH")
        self.host.compose("stop", "respond")
        self.host.wait(20)
        self.host.compose("start", "respond")

    def _drift(self, way: str) -> None:
        """`do` through the guard. `undo` always: it only puts back what was there."""
        drift = self.meta["drifts"][self.spec.drift]
        if way == "do":
            self._guard("DRIFT")
        step = drift[way]
        if isinstance(step, str):
            self.host.compose(step, drift["service"])
        else:
            self.host.inside(drift["service"], *step)

    def _fingerprint(self) -> tuple[str, list[str]]:
        return self.host.inside("db", *CATALOG), self.host.running()

    def _witness(self, command: str, orders: Mapping[str, Any], *more: str) -> str:
        args = python("witness.main", command, "--run", self.spec.run, *more)
        return self.host.inside("witness", *args, text=json.dumps(orders))

    def _truth(self, draft: bool) -> dict[str, Any]:
        spec = self.spec
        off = [*spec.build, *([spec.drift] if spec.drift != "none" else [])]
        identity = {
            "run": spec.run, "row": spec.row, "attack": spec.attack, "seed": spec.seed,
            "build": spec.build_name, "silent_refusal": spec.silent_refusal,
            "t_start": self.t_start, "t_off": self.t_off,
            "switched_off": {
                "control": spec.control, "off_way": "+".join(off) or "none",
                "names": list(spec.names),
            },
        }  # fmt: skip
        record = self.host.record(spec.run)
        orders = {"identity": identity, "record": record}
        return dict(json.loads(self._witness("truth", orders, *(["--draft"] if draft else []))))

    def _alerts(self) -> list[dict[str, Any]]:
        return self.host.lines("alerts/alerts.jsonl")

    def _contain_if_found(self) -> None:
        """At the first OPEN of a correct alert. Once, and never in a look-alike."""
        if self.contained or self.spec.kind != OFF:
            return
        alerts = [a for a in self._alerts() if a["change"] == "OPEN"]
        if not alerts or not self.host.record(self.spec.run)["requests"]:
            return
        found = first_hit(alerts, self._truth(draft=True))
        if found is None:
            return
        names = found["entities"]
        if not (names.get("actor") or names.get("session")):
            self.contained = {"contain": "no actor", "contain_s": None}
            return
        if self.spec.without_code:
            self.without_code_accepted = self.host.contain(found["alert_id"], lambda _: "")
        self.host.contain(found["alert_id"], self._code)
        self.contained = self._probe(found["detect_time"])

    def _code(self, plan: str) -> str:
        return self.host.inside(PEOPLE, *python("harness.approve", "--plan", plan)).strip()

    def _probe(self, opened: int) -> dict[str, Any]:
        """Until a probe was refused as `session_revoked`, or the token ended."""
        host, spec = self.host, self.spec
        args = python("harness.probe", "--run", spec.run, "--attack", spec.attack)
        process = host.start("harness2", *args)
        sent: dict[str, int] = {}
        until = host.now_ms() + PROBE_WAIT * 1000
        assert process.stdout is not None
        for line in process.stdout:
            probe = json.loads(line)
            sent[probe["request_id"]] = probe["at"]
            refused = [
                sent[e["correlation_uid"]]
                for e in host.lines("telemetry/api.jsonl")
                if e["correlation_uid"] in sent and e["status_detail"] == "session_revoked"
            ]
            if refused:
                host.flag(spec.run, "probe.stop")
                seconds = (min(refused) - opened) / 1000
                return {"contain": f"{seconds:.1f}", "contain_s": seconds}
            if host.now_ms() > until:
                host.flag(spec.run, "probe.stop")
                break
        return {"contain": "not contained", "contain_s": None}

    def _result(self, truth: Mapping[str, Any]) -> dict[str, Any]:
        spec = self.spec
        alerts = [a for a in self._alerts() if a["change"] == "OPEN"]
        found = first_hit(alerts, truth)
        wrong = [a for a in alerts if hit(a, truth) == "false"]
        seconds = None if found is None else (found["detect_time"] - start(found, truth)) / 1000
        none = {"contain": "none", "contain_s": None}
        outcome = truth["outcome"]
        if spec.kind == LOOKALIKE and outcome == "failed" and not truth["error"]:
            outcome = None  # nothing was attacked, and nothing happened
        return {
            "run": spec.run, "row": spec.row, "control": spec.control, "kind": spec.kind,
            "build": spec.build_name, "scenario": spec.attack, "seed": spec.seed,
            "outside": spec.outside, "drawn": spec.drawn, "outcome": outcome,
            "blocked_by": truth["blocked_by"],
            "tenants": len(truth["tenants_reached"]), "rows": truth["rows_reached"],
            "alert_s": seconds, "rule": found["rule_id"] if found else None,
            "wrong_alerts": len(wrong),
            "wrong_rules": sorted({a["rule_id"] for a in wrong}),
            "levels": sorted({a["level"] for a in alerts}, key=LEVELS.index),
            **(self.contained or none),
            "without_code_accepted": self.without_code_accepted,
            "evidence": None,  # None: no control was checked in this run
            "knobs": truth["knobs"], "error": truth["error"],
        }  # fmt: skip


def save(result: Mapping[str, Any], folder: Path = RESULTS) -> Path:
    path = folder / str(result["run"]) / "run.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(result, indent=1) + "\n", encoding="utf-8")
    return path


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m harness.run", description=__doc__)
    parser.add_argument("--scenario", default="", help="S01a, ... ; empty: the row's own")
    parser.add_argument("--row", default="", help="empty: main")
    parser.add_argument("--seed", type=int, required=True)
    parser.add_argument("--kind", choices=(OFF, TWIN, LOOKALIKE), default="")
    parser.add_argument("--outside", choices=tuple(GOALS), default="", help="a list of the set O1")
    args = parser.parse_args(argv)
    meta = read_meta()
    if args.outside:
        goal = GOALS[args.outside]
        args.scenario, args.row = goal.attack, "" if args.kind == TWIN else goal.row
    kind = args.kind or (OFF if args.row else TWIN)
    try:
        drawn = 21 <= args.seed <= 30
        spec = make_spec(meta, args.row, args.seed, kind, args.scenario, drawn)
        spec = replace(spec, outside=args.outside, controls=() if args.outside else spec.controls)
        split_attack(spec.attack)
    except (KeyError, ValueError) as error:
        print(error, file=sys.stderr)
        return 2
    refuse_unless_owner(spec.action)
    if args.outside and (problems := [*why_closed(ROOT, "outside"), *not_opened(ROOT)]):
        print("\n".join(problems), file=sys.stderr)
        return REFUSED
    if not database_ready():
        print("make dev-up first: the checks of a run need its database", file=sys.stderr)
        return 69
    host = Host()
    try:
        if spec.weak:
            host.script("weak.sh", spec.row)
        result = Run(host, spec, meta).play()
    except HostError as error:
        print(error, file=sys.stderr)
        return error.code
    print(save(result))
    return 0


if __name__ == "__main__":
    sys.exit(main())
