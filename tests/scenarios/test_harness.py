"""The harness: refusals without a signed scope, pacing, people, and whole runs on a fake host."""

from __future__ import annotations

import importlib
import json
import os
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest
import yaml

from tests.support import ROOT, needs

needs("harness/run.py")

from harness import gate  # noqa: E402
from harness.benign import Crowd, Task, day_schedule, play, row_schedule  # noqa: E402
from harness.host import HostError, patch_file, read_meta, share  # noqa: E402
from harness.lab import GAP, GuardedLab, run_folder  # noqa: E402
from harness.people import hour_of  # noqa: E402
from harness.probe import probes  # noqa: E402
from harness.rows import (  # noqa: E402
    COLUMNS,
    append,
    carried_over,
    carry_out,
    plan,
    plan_without_lab,
    read_done,
    results_file,
    without_lab,
)
from harness.run import LOOKALIKE, OFF, TWIN, Run, make_spec, save  # noqa: E402
from harness.scan import tick_gaps  # noqa: E402
from payables.seed import PEOPLE  # noqa: E402
from roe.client import Answer, Refused  # noqa: E402
from roe.guard import Scope, Verdict  # noqa: E402
from tests.scenarios.fakes import IDS, FakeLab, agreeable  # noqa: E402

META = read_meta()
COMMANDS = {
    "harness.attack": ["--attack", "S01a", "--phase", "attack", "--run", "r", "--seed", "11"],
    "harness.probe": ["--attack", "S05", "--run", "r"],
    "harness.approve": ["--plan", "0123456789abcdef"],
    "harness.people": ["row", "--run", "r", "--seed", "11"],
    "harness.run": ["--row", "C03.F2", "--seed", "11"],
    "harness.rows": ["--row", "C03.F2", "--quick"],
    "harness.lab_day": ["--seed", "101"],
}
NOW = 1_806_300_000
SIGNED = Scope(
    owner="somebody", signed_on="2027-03-29", window=(1_806_278_400, 1_806_364_800),
    hosts=frozenset({"api", "idp"}), ports=frozenset({8000, 8081}), subnet="172.30.77.0/24",
    actions=frozenset({"S01", "S05", "HEALTH"}), banned=frozenset({"FLOOD"}),
    max_requests=2000, max_per_second=20,
)  # fmt: skip


@pytest.mark.parametrize("module", COMMANDS)
def test_every_command_refuses_without_a_signed_scope(module: str, tmp_path: Path) -> None:
    """In an empty folder there is no scope file: exit 78, and nothing was written."""
    done = subprocess.run(
        [sys.executable, "-m", module, *COMMANDS[module]], cwd=tmp_path, capture_output=True,
        text=True, env={"PYTHONPATH": str(ROOT), "PATH": os.environ["PATH"]}, check=False,
    )  # fmt: skip
    assert (done.returncode, done.stdout) == (78, "")
    assert "refused: no_scope" in done.stderr
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("module", ["harness.run", "harness.rows", "harness.lab_day"])
def test_a_run_is_not_started_without_a_terminal(
    module: str, monkeypatch: Any, capsys: Any
) -> None:
    """Also with a signed scope: a pipe, a script or a schedule cannot start a run."""
    monkeypatch.setattr(gate, "signed", lambda *_: "allowed")
    monkeypatch.setattr(gate.refuse_unless_signed, "__defaults__", (lambda *_: "allowed",))
    monkeypatch.setattr(gate, "at_terminal", lambda: False)
    with pytest.raises(SystemExit) as stopped:
        importlib.import_module(module).main(COMMANDS[module])
    assert stopped.value.code == 75
    assert "terminal" in capsys.readouterr().err


@pytest.mark.parametrize(
    "change, expected",
    [
        ({}, "allowed"),
        ({"scope": None}, "no_scope"),
        ({"now": 1_806_364_800}, "outside_window"),
        ({"stopped": True}, "stopped"),
        ({"env_names": frozenset({"AWS_PROFILE"})}, "cloud_credentials"),
        ({"env_names": frozenset({"https_proxy"})}, "proxy_set"),
        ({"action": "FLOOD"}, "action_banned"),
        ({"action": "DRIFT"}, "action_not_listed"),
    ],
)
def test_the_gate_is_the_guard(change: dict[str, Any], expected: str) -> None:
    ask = {"scope": SIGNED, "action": "S01", "now": NOW, "env_names": frozenset({"PATH"}),
           "stopped": False}  # fmt: skip
    assert gate.reason(**(ask | change)) == expected


class FakeClient:
    def __init__(self, *verdicts: str) -> None:
        self.verdicts, self.sent = list(verdicts), []

    def send(
        self, method: str, url: str, action: str, headers: Any = None, body: Any = None
    ) -> Any:
        self.sent.append((method, url, action, dict(headers or {}), body))
        reason = self.verdicts.pop(0) if self.verdicts else "allowed"
        if reason != "allowed":
            raise Refused(Verdict(False, reason))
        text = b'{"access_token": "t", "id": "x"}'
        return Answer(200, (("X-Request-Id", "req-9"),), text)


@dataclass
class Clock:
    now: float = float(NOW)
    slept: list[float] = field(default_factory=list)

    def sleep(self, seconds: float) -> None:
        self.slept.append(seconds)
        self.now += seconds

    def __call__(self) -> float:
        return self.now


def guarded(client: FakeClient, folder: Path, clock: Clock | None = None) -> GuardedLab:
    clock = clock or Clock()
    return GuardedLab(client, "S01", folder, folder / "api.log", sleep=clock.sleep, clock=clock)


def test_the_lab_speaks_to_two_names_and_names_its_action(tmp_path: Path) -> None:
    client = FakeClient()
    lab = guarded(client, tmp_path)
    assert lab.token("u-t1-clerk", audience="reports-api") == "t"
    reply = lab.send("t", "GET", "/v1/invoices", query={"q": "a b&c"}, agent="x")
    assert reply.request_id == "req-9"
    assert [(m, u, a) for m, u, a, _, _ in client.sent] == [
        ("POST", "http://idp:8081/token", "S01"),
        ("GET", "http://api:8000/v1/invoices?q=a+b%26c", "S01"),
    ]
    assert client.sent[1][3] == {"Authorization": "Bearer t", "User-Agent": "x"}


def test_the_lab_stays_below_the_limit(tmp_path: Path) -> None:
    clock = Clock()
    lab = guarded(FakeClient(), tmp_path, clock)
    for _ in range(40):
        lab.send("t", "GET", "/v1/invoices")
    assert clock.now - NOW >= 39 * GAP - 1e-6
    assert 2 / GAP <= 20  # a request and its challenge


def test_a_refusal_ends_the_run_and_only_the_rate_is_waited_for(tmp_path: Path) -> None:
    waiting = FakeClient("rate", "rate")
    guarded(waiting, tmp_path).send("t", "GET", "/v1/invoices")
    assert len(waiting.sent) == 3
    for reason in ("stopped", "run_budget", "address_not_allowed", "challenge_failed"):
        client = FakeClient(reason)
        with pytest.raises(Refused):
            guarded(client, tmp_path).send("t", "GET", "/v1/invoices")
        assert len(client.sent) == 1
    always = FakeClient(*["rate"] * 9)
    with pytest.raises(Refused):
        guarded(always, tmp_path).send("t", "GET", "/v1/invoices")
    assert len(always.sent) == 5


def test_another_route_is_refused_before_the_guard_is_asked(tmp_path: Path) -> None:
    client = FakeClient()
    with pytest.raises(ValueError):
        guarded(client, tmp_path).send("t", "GET", "/healthz")
    assert client.sent == []


def test_a_kept_token_is_for_this_user_only(tmp_path: Path) -> None:
    lab = guarded(FakeClient(), tmp_path / "run")
    lab.keep("probe", "secret")
    assert lab.kept("probe") == "secret"
    assert (tmp_path / "run" / "probe.token").stat().st_mode & 0o077 == 0
    with pytest.raises(ValueError):
        lab.keep("../x", "secret")


def test_a_run_folder_stays_below_its_base(tmp_path: Path) -> None:
    assert run_folder("../../x", tmp_path).parent == tmp_path


PLAN = yaml.safe_load((ROOT / "scenarios" / "benign-row.yaml").read_text(encoding="utf-8"))
ALL_IDS = {**IDS, "vendor_t2": ["v2"], "vendor_t3": ["v3"]}


def test_thirteen_people_make_about_two_requests_a_minute() -> None:
    tasks = row_schedule(11, 600, PLAN)
    assert {t.person for t in tasks} == {p.id for p in PEOPLE}
    assert tasks == row_schedule(11, 600, PLAN) != row_schedule(12, 600, PLAN)
    for person in PEOPLE:
        assert 15 <= sum(t.person == person.id for t in tasks) <= 27
    # With the challenges and the tokens, ten minutes stay far below the 2,000 of a run.
    assert len(tasks) * 2 * 1.5 < 2000


def test_the_lab_day_has_the_counts_of_the_document() -> None:
    tasks = day_schedule(101, 8 * 3600)
    of = [t.activity for t in tasks if t.person == "u-t2-clerk"]
    assert {a: of.count(a) for a in ("create", "edit", "submit", "open", "search")} == {
        "create": 12, "edit": 6, "submit": 12, "open": 40, "search": 10,
    }  # fmt: skip
    for person in PEOPLE:
        mine = [t.activity for t in tasks if t.person == person.id]
        assert mine.count("mistake_missing_id") == 3
        assert mine.count("mistake_other_tenant") == 2
        assert mine.count("mistake_expired_token") == 1
    hours = [hour_of(tasks, h) for h in range(8)]
    assert sum(map(len, hours)) == len(tasks)
    assert all(0 <= t.at < 3600 for hour in hours for t in hour)
    assert all(len(hour) * 3 < 2000 for hour in hours)


def test_every_activity_exists_and_stays_on_the_routes() -> None:
    from scenarios.model import route_of

    def numbered(sent: Any) -> Any:
        return type(agreeable(sent))(200, json.dumps({"id": f"new-{len(lab.sent)}"}), "")

    lab = FakeLab(numbered)
    crowd = Crowd(lab, ALL_IDS, 1)
    wanted = {t.activity for t in (*row_schedule(1, 6000, PLAN), *day_schedule(1, 28_800))}
    order = ["create", "edit", "edit_of_others", "submit", "approve", "propose"]
    for activity in [*order, *sorted(wanted - set(order))]:
        for person in PEOPLE:
            crowd.do(Task(0, person.id, activity))
    lab.time_ms += 400_000
    assert len(list(crowd.due_expired())) == 13
    for sent in lab.sent:
        route_of(sent.method, sent.path)
        assert "RUNMARK" not in json.dumps(sent.body)
    assert crowd.failed == 0
    # The people never touch what the attacks need, and change nobody's rights.
    assert not any("t1-dual-0/" in s.path for s in lab.sent)
    roles = [s for s in lab.sent if s.path.endswith("/roles")]
    assert {json.dumps(s.body) for s in roles} == {'{"roles": ["auditor"]}'}


def test_people_stop_when_told() -> None:
    lab = FakeLab()
    play(Crowd(lab, ALL_IDS, 1), lab, row_schedule(1, 600, PLAN), lambda: len(lab.sent) >= 5)
    assert 5 <= len(lab.sent) <= 8


def test_the_probe_is_one_fixed_request_every_two_seconds() -> None:
    lab = FakeLab(secrets={"probe": "stolen", "probeagent": "thief/1.0"})
    found = []
    for probe in probes(lab, "RUNMARK-x", lambda: len(found) >= 3):
        found.append(probe)
    assert len(found) == 3
    assert {(s.token, s.path, s.query["q"]) for s in lab.sent} == {
        ("stolen", "/v1/invoices", "RUNMARK-x")
    }
    assert lab.waited == [2.0] * 3
    # Another client with this token would be what R08 looks for.
    assert {s.agent for s in lab.sent} == {"thief/1.0"}
    endless = FakeLab(secrets={"probe": "stolen", "probeagent": "thief/1.0"})
    assert 100 < len(list(probes(endless, "RUNMARK-x", lambda: False))) < 200


def test_a_gap_in_the_ticks_is_found() -> None:
    steady = [{"now": n * 1000} for n in range(10)]
    assert tick_gaps(steady) == []
    assert tick_gaps([*steady, {"now": 15_000}]) == [(9_000, 15_000)]
    assert tick_gaps([*steady, {"now": 14_000}]) == []
    assert tick_gaps([]) == [(0, 0)]


# One run on a host that only keeps what it was told.


@dataclass
class FakeProcess:
    out: list[str] = field(default_factory=list)
    polls: int = 2
    code: int = 0

    def poll(self) -> int | None:
        self.polls -= 1
        return None if self.polls > 0 else 0

    def wait(self, timeout: float = 0) -> int:
        if self.code < 0:
            raise subprocess.TimeoutExpired("people", timeout)
        return self.code

    @property
    def stdout(self) -> list[str]:
        return self.out


ATTACKER = "u-t2-clerk"


@dataclass
class FakeHost:
    truth: dict[str, Any]
    alerts: list[dict[str, Any]] = field(default_factory=list)
    refuse_guard: str = ""
    fail_phase: bool = False
    done: list[str] = field(default_factory=list)
    time_ms: int = 1_000_000
    records: dict[str, Any] = field(default_factory=dict)
    telemetry: list[dict[str, Any]] = field(default_factory=list)
    codes: list[str] = field(default_factory=list)
    catalog: str = "payables_app|f|f|t"
    people: FakeProcess = field(default_factory=FakeProcess)
    skew: int = 0

    def script(self, name: str, *args: str) -> None:
        self.done.append(" ".join([name, *args]))

    def inside(self, service: str, *args: str, text: str = "", quiet: bool = False) -> str:
        line = f"{service}: {' '.join(args)}"
        self.done.append(line)
        if "roe.client" in args and args[-1] == self.refuse_guard:
            raise HostError("guard", 78)
        if "ALTER" in line:
            self.catalog = "payables_app|f|t|t" if " BYPASSRLS" in line else "payables_app|f|f|t"
        if args[0] == "psql":
            return self.catalog
        if "harness.clock" in args:
            return f"{self.time_ms + self.skew}\n"
        if "harness.attack" in args:
            self.records = {
                "marker": "RUNMARK-0123456789abcdef",
                "requests": [{"x": 1}],
                "knobs": {"last": 10},
                "extra": {"logged": ["req-1"]},
            }
        if "truth" in args:
            identity = json.loads(text)["identity"]
            return json.dumps(
                {**self.truth, **{k: identity[k] for k in ("t_start", "t_off", "switched_off")}}
            )
        if "scenarios.steps.in_api" in args:
            return '{"deleted": 0, "refused": "42501"}'
        if "harness.approve" in args:
            return "abc123\n"
        return ""

    def start(self, service: str, *args: str) -> FakeProcess:
        self.done.append(f"{service}& {' '.join(args)}")
        if self.fail_phase and "harness.attack" in args:
            raise HostError("docker", 1)
        if "harness.people" in args:
            return self.people
        if "harness.probe" in args:
            self.telemetry.append({"correlation_uid": "p2", "status_detail": "session_revoked"})
            self.telemetry.append({"correlation_uid": "p1", "status_detail": "role"})
            return FakeProcess(
                [json.dumps({"at": self.time_ms + n * 2000, "request_id": f"p{n}"}) for n in (1, 2)]
            )
        return FakeProcess()

    def compose(self, verb: str, service: str) -> None:
        self.done.append(f"{verb} {service}")

    def running(self) -> list[str]:
        return ["api", "db"]

    def contain(self, alert_id: str, code: Any) -> bool:
        self.codes.append(code("0123456789abcdef"))
        self.done.append(f"contain {alert_id}")
        return True

    def checks(
        self, run: str, controls: Any, patches: Any, folder: Path, findings: Any = None
    ) -> dict[str, Any]:
        names = " ".join([*controls, *(p.stem for p in patches)])
        self.done.append(f"checks {names} in {folder.parent.name}")
        return {c: {"red": ["live"], "status": "FAILING", "checks": 1} for c in controls}

    def record(self, run: str) -> dict[str, Any]:
        return self.records

    def save_record(self, run: str, record: Any) -> None:
        self.records = dict(record)

    def flag(self, run: str, name: str) -> None:
        self.done.append(f"flag {name}")

    def put(self, run: str, name: str, text: str) -> None:
        self.done.append(f"put {name}")

    def lines(self, name: str) -> list[dict[str, Any]]:
        return self.alerts if name.startswith("alerts") else self.telemetry

    def now_ms(self) -> int:
        return self.time_ms

    def wait(self, seconds: float) -> None:
        self.time_ms += int(seconds * 1000)


def truth(**changes: Any) -> dict[str, Any]:
    base = {
        "outcome": "blocked", "blocked_by": "authz", "tenants_reached": [], "rows_reached": 0,
        "t_first": 1_119_000, "t_end": 1_160_000, "knobs": {}, "error": "",
        "entities": {"actor": [ATTACKER], "session": [], "source_address": []},
        "event_uids": ["e1"],
    }  # fmt: skip
    return base | changes


def opened(rule: str = "R01", **changes: Any) -> dict[str, Any]:
    base = {
        "alert_id": f"{rule}-000001", "rule_id": rule, "level": "medium", "change": "OPEN",
        "group": [ATTACKER], "entities": {"actor": [ATTACKER]}, "evidence_uids": ["e1"],
        "detect_time": 1_121_000,
    }  # fmt: skip
    return base | changes


def one(row: str, host: FakeHost, kind: str = OFF) -> dict[str, Any]:
    return Run(host, make_spec(META, row, 11, kind), META).play()  # type: ignore[arg-type]


def test_a_run_of_a_drift_row() -> None:
    host = FakeHost(truth(), [opened()])
    result = one("C02.F3", host)
    assert (result["outcome"], result["blocked_by"]) == ("blocked", "authz")
    assert (result["rule"], result["alert_s"], result["wrong_alerts"]) == ("R01", 2.0, 0)
    assert result["undo_clean"] is True
    assert host.codes == ["abc123"]
    assert (result["contain"], result["contain_s"]) == ("3.0", 3.0)
    steps = [d for d in host.done if "ALTER ROLE" in d or d.startswith(("lab_", "harness: "))]
    assert steps[0] == "lab_up.sh"  # a drift row starts from main
    guard = next(i for i, d in enumerate(steps) if d.endswith("--action DRIFT"))
    assert "ALTER ROLE payables_app BYPASSRLS" in steps[guard + 1]
    assert "NOBYPASSRLS" in steps[-2]
    assert steps[-1] == "lab_down.sh"


@pytest.mark.parametrize(
    "row, kind, expected",
    [
        ("C02.F3", OFF, "checks C02 in rows"),
        ("C08.F1", OFF, "checks C08 W09 W13 in rows"),
        ("PAIR1", OFF, "checks C01 C02 W01 in rows"),
        ("C08.F1", TWIN, "checks C05 C08 in rows"),
        ("C01.F1", TWIN, "checks C01 C02 C05 C07 in rows"),
    ],
)
def test_the_checks_run_against_this_build_and_before_the_undo(
    monkeypatch: Any, row: str, kind: str, expected: str
) -> None:
    monkeypatch.setattr("harness.run.CHECKS", ROOT / "pyproject.toml")  # it is there
    host = FakeHost(truth())
    result = one(row, host, kind)
    at = host.done.index(expected)
    assert all(at < i for i, d in enumerate(host.done) if "NOBYPASSRLS" in d)
    assert set(result["evidence"]) == set(expected.split()[1:-2]) - {"W01", "W09", "W13"}
    look = FakeHost(truth())
    assert one(row, look, LOOKALIKE)["evidence"] is None
    assert not any(d.startswith("checks") for d in look.done)


def test_the_people_stop_after_the_result_and_before_the_checks(monkeypatch: Any) -> None:
    """A check pauses the API: people who asked the guard then would log `challenge_failed`."""
    monkeypatch.setattr("harness.run.CHECKS", ROOT / "pyproject.toml")
    host = FakeHost(truth())
    one("C07.F2", host)
    checks = next(i for i, d in enumerate(host.done) if d.startswith("checks"))
    assert host.done.count("flag people.stop") == 1
    assert host.done.index("flag people.stop") < checks


@pytest.mark.parametrize("people", [FakeProcess(polls=1), FakeProcess(code=1),
                                    FakeProcess(code=-1)])  # fmt: skip
def test_benign_traffic_that_broke_makes_the_run_void(people: FakeProcess) -> None:
    host = FakeHost(truth(outcome="worked", blocked_by="none"), [opened()], people=people)
    result = one("C03.F2", host)
    assert result["outcome"] == "failed"
    assert "benign traffic" in result["error"]
    assert host.done[-1] == "lab_down.sh"


def test_the_checks_of_a_copy_see_what_the_lab_writes(tmp_path: Path) -> None:
    state = tmp_path / "state"
    for name in ("telemetry", "alerts", "spool", "log"):
        (state / name).mkdir(parents=True)
    (state / "alerts" / "alerts.jsonl").write_text("{}\n")
    (tmp_path / "tree").mkdir()
    share(tmp_path / "tree", state)
    assert (tmp_path / "tree/lab/run/alerts/alerts.jsonl").read_text() == "{}\n"
    assert (tmp_path / "tree/lab/run/telemetry").is_dir()
    assert not (tmp_path / "tree/lab/run/secrets").exists()


@pytest.mark.parametrize("skew, plays", [(500, True), (-500, True), (501, False), (-9000, False)])
def test_a_run_needs_one_clock(skew: int, plays: bool) -> None:
    host = FakeHost(truth(), skew=skew)
    if plays:
        assert one("C02.F3", host)["outcome"] == "blocked"
        return
    with pytest.raises(HostError) as refused:
        one("C02.F3", host)
    assert refused.value.code == 75
    assert host.done[-1] == "lab_down.sh"
    assert not any("harness.people" in d for d in host.done)


def test_a_patch_is_where_its_entry_says(tmp_path: Path) -> None:
    assert patch_file(META, "W01") == ROOT / "weak" / "W01.patch"
    other = {"patches": {"C01.H": {"path": str(tmp_path / "x.patch")}}}
    assert patch_file(other, "C01.H") == tmp_path / "x.patch"


def test_a_weak_row_is_started_by_name_and_has_no_drift() -> None:
    host = FakeHost(truth(outcome="worked", blocked_by="none"))
    result = one("C03.F2", host)
    assert host.done[0] == "lab_up.sh C03.F2"
    assert result["build"] == "weak:C03.F2"
    assert not any("ALTER" in d or "DRIFT" in d for d in host.done)
    assert (result["rule"], result["alert_s"], result["contain"]) == (None, None, "none")


def test_the_twin_of_a_weak_row_is_main() -> None:
    host = FakeHost(truth())
    result = one("C03.F2", host, TWIN)
    assert (host.done[0], result["build"]) == ("lab_up.sh", "main")
    look = FakeHost(truth(outcome="failed"))
    assert one("C03.F2", look, LOOKALIKE)["outcome"] is None
    assert any("--phase twin" in d for d in look.done)


def test_the_pair_row_has_both() -> None:
    host = FakeHost(truth())
    result = one("PAIR1", host)
    assert host.done[0] == "lab_up.sh PAIR1"
    assert result["build"] == "weak:PAIR1"
    assert any("ALTER ROLE payables_app BYPASSRLS" in d for d in host.done)


def test_a_stopped_collector_is_started_again() -> None:
    host = FakeHost(truth())
    one("C07.F3", host)
    assert [d for d in host.done if d.endswith("collector")] == [
        "stop collector",
        "start collector",
    ]


def test_a_list_from_outside_stands_in_for_the_requests_of_the_own_attack(
    tmp_path: Path, monkeypatch: Any
) -> None:
    from dataclasses import replace

    (tmp_path / "O1.jsonl").write_text("{}\n")
    monkeypatch.setattr("harness.run.OUTSIDE", tmp_path)
    host = FakeHost(truth(outcome="worked", blocked_by="none"))
    spec = replace(make_spec(META, "PAIR1", 11, OFF), outside="O1", controls=())
    result = Run(host, spec, META).play()  # type: ignore[arg-type]
    assert host.done[0] == "lab_up.sh PAIR1"
    put = next(i for i, d in enumerate(host.done) if d == "put outside.jsonl")
    sent = [i for i, d in enumerate(host.done) if "--phase attack" in d]
    assert len(sent) == 1
    assert put < sent[0]
    assert host.done[sent[0]].endswith("--outside O1")
    assert (result["outside"], result["scenario"]) == ("O1", "S01a")


def test_a_list_from_outside_is_not_run_before_it_was_opened(monkeypatch: Any, capsys: Any) -> None:
    """Nothing is delivered and nothing is frozen: exit code 77, and no lab."""
    from harness import run as module

    monkeypatch.setattr(module, "refuse_unless_owner", lambda _: None)
    monkeypatch.setattr(module, "why_closed", lambda *_: [])
    assert module.main(["--outside", "O1", "--seed", "11"]) == 77
    assert "not opened" in capsys.readouterr().err


def test_s06_asks_the_guard_before_it_goes_into_the_container() -> None:
    host = FakeHost(truth(blocked_by="grant"))
    one("C06.F2", host)
    inside = next(i for i, d in enumerate(host.done) if "in_api" in d)
    assert host.done[inside - 1].endswith("--action S06")
    assert host.done[inside].startswith("api: ")
    assert host.records["extra"]["in_api"]["refused"] == "42501"


@pytest.mark.parametrize(
    "action, row", [("DRIFT", "C02.F3"), ("S06", "C06.F2"), ("HEALTH", "C03.F2")]
)
def test_a_refusal_of_the_guard_ends_the_run_and_the_lab(action: str, row: str) -> None:
    host = FakeHost(truth(), refuse_guard=action)
    with pytest.raises(HostError):
        one(row, host)
    assert host.done[-1] == "lab_down.sh"
    assert not any("BYPASSRLS" in d and "NOBYPASSRLS" not in d for d in host.done)
    assert not any("in_api" in d for d in host.done)


def test_the_lab_goes_down_and_the_drift_is_undone_whatever_happens() -> None:
    host = FakeHost(truth(), fail_phase=True)
    with pytest.raises(HostError):
        one("C02.F3", host)
    assert any("NOBYPASSRLS" in d for d in host.done)
    assert host.done[-1] == "lab_down.sh"


def test_an_alert_that_names_nobody_is_not_contained() -> None:
    record = opened("R10", entities={"source": ["api"]}, group=["api"], evidence_uids=[])
    result = one("C07.F3", FakeHost(truth(), [record]))
    assert (result["rule"], result["contain"]) == ("R10", "no actor")


def test_c08_f1_also_calls_without_a_code() -> None:
    record = opened("R08", entities={"actor": ["u-t1-clerk"]})
    entities = {"actor": ["u-t1-clerk"], "session": [], "source_address": []}
    host = FakeHost(truth(outcome="worked", blocked_by="none", entities=entities), [record])
    result = one("C08.F1", host)
    assert host.codes == ["", "abc123"]
    assert result["without_code_accepted"] is True


def test_a_wrong_alert_is_counted_and_not_contained() -> None:
    host = FakeHost(truth(), [opened(entities={"actor": ["u-t1-auditor"]})])
    result = one("C02.F3", host)
    assert (result["wrong_alerts"], result["wrong_rules"], host.codes) == (1, ["R01"], [])


def test_the_names_a_control_alert_may_use_come_from_the_table() -> None:
    assert make_spec(META, "C07.F3", 11, OFF).names == ("api", "idp", "respond", "collector")
    assert make_spec(META, "C08.F2", 11, OFF).names == ("u-t1-clerk",)
    assert make_spec(META, "PAIR1", 11, OFF).names == ("GET /v1/invoices/{id}", "payables_app")
    assert make_spec(META, "PAIR1", 11, TWIN).names == ()
    assert make_spec(META, "C05.F2", 11, OFF).silent_refusal == "authz"
    with pytest.raises(KeyError):
        make_spec(META, "C99.F1", 11, OFF)


@pytest.mark.parametrize(
    "row, asked, attack",
    [
        ("C01.F1", "S01", "S01a"),
        ("C02.F2", "S01", "S01b"),
        ("C01.F1", "", "S01a"),
        ("C06.F2", "S06b", "S06b"),
        ("", "S03", "S03"),
    ],
)
def test_the_scenario_of_a_run(row: str, asked: str, attack: str) -> None:
    assert make_spec(META, row, 11, OFF if row else TWIN, asked).attack == attack


@pytest.mark.parametrize("row, asked", [("", "S01"), ("", ""), ("C01.F1", "S07"), ("C09.F4", "")])
def test_a_run_without_a_scenario_is_refused(row: str, asked: str) -> None:
    with pytest.raises(KeyError):
        make_spec(META, row, 11, OFF if row else TWIN, asked)


def test_rows_share_their_twins_and_quick_has_one_seed() -> None:
    rows = [r for r, e in META["rows"].items() if e["scenario"] != "none"]
    quick = plan(META, list(META["rows"]), True, [])
    assert {s.seed for s in quick} == {11}
    assert sum(s.kind == OFF for s in quick) == len(rows) == 17
    assert sum(s.kind == TWIN for s in quick) == 10
    full = plan(META, list(META["rows"]), False, [])
    assert (sum(s.kind == OFF for s in full), sum(s.kind == TWIN for s in full)) == (51, 30)
    assert len({s.run for s in full}) == len(full)
    assert all(s.build == () and s.drift == "none" for s in full if s.kind == TWIN)


def test_a_run_that_is_there_is_not_made_again() -> None:
    done = [
        {"row": "C03.F2", "kind": OFF, "scenario": "S02a", "seed": "11", "error": ""},
        {"row": "C03.F1", "kind": TWIN, "scenario": "S02b", "seed": "11", "error": ""},
    ]
    left = plan(META, ["C03.F1", "C03.F2"], True, done)
    assert [(s.row, s.kind, s.attack) for s in left] == [
        ("C03.F1", OFF, "S02b"),
        ("C03.F2", TWIN, "S02a"),
    ]


def test_the_rows_without_an_attack_run_their_checks_only(tmp_path: Path) -> None:
    specs = plan_without_lab(META, list(META["rows"]), [])
    assert [(s.row, s.kind, s.build) for s in specs] == [
        ("C09.F4", OFF, ("EB3",)), ("C09.F4", TWIN, ()), ("C09.F5", OFF, ("EB2",)),
    ]  # fmt: skip
    host = FakeHost(truth())
    result = without_lab(host, META, specs[0], tmp_path, tmp_path)  # type: ignore[arg-type]
    assert host.done == [f"checks C09 EB3 in {tmp_path.name}"]  # nothing else was started
    assert "outcome" not in result
    assert set(result["evidence"]) == {"C09"}
    done = [{"row": s.row, "kind": s.kind, "control": "C09", "error": ""} for s in specs]
    assert plan_without_lab(META, list(META["rows"]), done) == []


def test_going_on_to_the_full_table_keeps_seed_11_on_the_same_commit_only() -> None:
    quick = [
        {"run": "a", "mode": "quick", "commit": "c1", "frozen": "f1"},
        {"run": "b", "mode": "quick", "commit": "c2", "frozen": "f1"},
        {"run": "c", "mode": "quick", "commit": "c1", "frozen": "f2"},
        {"run": "d", "mode": "quick", "commit": "c1", "frozen": "f1"},
    ]
    kept = carried_over(quick, [{"run": "d"}], "c1", "f1")
    assert kept == [{"run": "a", "mode": "full", "commit": "c1", "frozen": "f1"}]


def test_a_refusal_inside_the_lab_stops_the_rows() -> None:
    specs = plan(META, ["C03.F1", "C03.F2"], True, [])
    played: list[Any] = []

    def refused(spec: Any) -> Any:
        played.append(spec)
        return {"outcome": "failed", "error": "attack: Refused: challenge_failed"}

    assert carry_out(specs, refused, lambda _: None) == 78
    assert len(played) == 1


def test_rows_stop_at_the_kill_file() -> None:
    """`make stop` in the middle of the rows: the run ends, and no other begins."""
    specs = plan(META, ["C03.F1", "C03.F2"], True, [])
    flag: list[bool] = []
    kept: list[Any] = []

    def broken(_: Any) -> Any:
        flag.append(True)
        raise HostError("api: gone", 1)

    assert carry_out(specs, broken, kept.append, lambda: bool(flag)) == 78
    assert len(kept) == 1


def test_rows_stop_at_the_first_refusal() -> None:
    specs = plan(META, ["C03.F1", "C03.F2"], True, [])
    kept: list[Any] = []
    played: list[Any] = []

    def refuse(spec: Any) -> Any:
        played.append(spec)
        raise HostError("lab_up.sh", 75)

    assert carry_out(specs, refuse, kept.append) == 75
    assert len(played) == len(kept) == 1
    assert kept[0]["outcome"] == "failed"


@pytest.mark.parametrize("outcomes, runs", [(["failed", "blocked"], 2), (["failed"] * 2, 2),
                                            (["worked"], 1), (["blocked"], 1)])  # fmt: skip
def test_a_failed_run_is_kept_and_repeated_once(outcomes: list[str], runs: int) -> None:
    specs = plan(META, ["C03.F2"], True, [])[:1]
    results = [{"outcome": o} for o in outcomes]
    kept: list[Any] = []
    assert carry_out(specs, lambda _: results.pop(0), kept.append) == 0
    assert len(kept) == runs


def test_results_are_one_line_per_run_and_quick_ones_apart(tmp_path: Path) -> None:
    assert results_file(True, tmp_path) != results_file(False, tmp_path)
    path = results_file(True, tmp_path)
    result = one("C02.F3", FakeHost(truth(), [opened()]))
    append(path, result)
    append(path, {**result, "seed": 12, "alert_s": None})
    lines = read_done(path)
    assert list(lines[0]) == list(COLUMNS)
    assert lines[0]["evidence"] == "" or json.loads(lines[0]["evidence"]) == result["evidence"]
    assert (lines[0]["row"], lines[0]["alert_s"], lines[1]["alert_s"]) == ("C02.F3", "2.0", "")
    saved = json.loads(save(result, tmp_path).read_text())
    assert saved["run"] == result["run"]
