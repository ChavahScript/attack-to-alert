"""A whole run in one process: nothing listens, no container is started, the clock is simulated.

`Rehearsal` stands in for the owner's machine (`harness.host.Host`). The API runs in process on a
throwaway database; collector, engine, witness and containment are the real ones over files in a
temporary folder; people, attack steps and probe are the real ones behind the real guard, whose
requests end in the test client. It shows that the parts fit together. It is no row of the table: no
lab was started, and what it gives is no result.
"""

from __future__ import annotations

import json
import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import psycopg
import yaml
from psycopg.rows import dict_row
from starlette.testclient import TestClient

from collector.run import Collector
from collector.sources import SpoolSource, TableSource
from engine.load import load_rules
from engine.run import Engine, Feed, Runner
from harness import attack, benign, probe
from harness.ids import choose
from harness.lab import GuardedLab
from idp.issuer import create_app as issuer_app
from payables.heartbeat import table_writer
from payables.spool import Spool
from respond.contain import Containment, approval_code, find_alert
from roe.client import Answer, Refused
from roe.guard import Attempt, Scope, World, authorise
from scenarios.model import split_attack
from scenarios.steps import in_api
from tests.support import ROOT, Api, TestDatabase
from witness import main as witness
from witness.oracle import State, truth

KEY = bytes(range(32))
START = 1_806_300_000_000
SOURCES = ("api", "idp", "respond", "collector")
ADDRESS = {"harness": "172.30.77.30", "harness2": "172.30.77.31", "harness3": "172.30.77.32"}
# The scope of SPEC 3.4. It belongs to this file, lies in 2027 and is written nowhere.
SCOPE = Scope(
    owner="rehearsal", signed_on="2027-03-29", window=(1_806_278_400, 1_806_364_800),
    hosts=frozenset({"api", "idp"}), ports=frozenset({8000, 8081}), subnet="172.30.77.0/24",
    actions=frozenset({"S01", "S02", "S03", "S04", "S05", "S06", "DRIFT", "HEALTH"}),
    banned=frozenset({"FLOOD", "DOS", "SCAN"}), max_requests=2000, max_per_second=20,
)  # fmt: skip
NAMES = {"api": "172.30.77.10", "idp": "172.30.77.11"}


class Process(threading.Thread):
    """Something the harness starts in a container. It runs only while the clock lets it."""

    def __init__(self, world: Rehearsal, work: Callable[[Process], int | None]) -> None:
        super().__init__(daemon=True)
        self.world, self._work = world, work
        self.wake = world.now
        self._go, self._rest = threading.Event(), threading.Event()
        self.code: int | None = None
        self.error: BaseException | None = None
        self.out: list[str] = []
        self.start()
        world.processes.append(self)

    def run(self) -> None:
        self._go.wait()
        self._go.clear()
        try:
            self.code = self._work(self) or 0
        except BaseException as error:  # shown by the one who waits
            self.error, self.code = error, 1
        self._rest.set()

    def step(self) -> None:
        """Let it run until it waits again or ends. One thread at a time, so runs repeat."""
        self._rest.clear()
        self._go.set()
        assert self._rest.wait(60), "a step does not come back"

    def sleep(self, seconds: float) -> None:
        self.wake = self.world.now + max(1, int(seconds * 1000))
        self._rest.set()
        self._go.wait()
        self._go.clear()
        if self.world.closing:
            raise SystemExit

    def poll(self) -> int | None:
        return self.code

    def wait(self, timeout: float = 0) -> int:
        end = self.world.now + int(timeout * 1000)
        while self.code is None and self.world.now < end:
            self.world.wait(0.5)
        assert self.code is not None, "does not end"
        if self.error is not None:
            raise AssertionError(f"a process of the rehearsal: {self.error!r}") from self.error
        return self.code

    @property
    def stdout(self) -> Iterator[str]:
        given = 0
        while True:
            while given < len(self.out):
                given += 1
                yield self.out[given - 1]
            if self.code is not None:
                return
            self.world.wait(1)


class Client:
    """The guard, then the test client of a container's address. Counts like `roe.client`."""

    def __init__(self, world: Rehearsal, run: str, service: str) -> None:
        self._world, self._run, self._service = world, run, service

    def send(
        self, method: str, url: str, action: str, headers: Any = None, body: Any = None
    ) -> Answer:
        world = self._world
        sent = world.sent.setdefault(self._run, [])
        recent = sum(t > world.now - 1000 for t in sent)
        sent.append(world.now)  # the challenge
        world.guard(url, action, len(sent), recent + 1)
        sent.append(world.now)
        host, _, rest = url.removeprefix("http://").partition(":")
        target = world.clients[self._service, host]
        # The test client follows no redirect and has no proxy.
        reply = target.request(
            method, rest[rest.index("/") :], headers=headers or {}, content=body,
            follow_redirects=False,
        )  # fmt: skip
        return Answer(reply.status_code, tuple(reply.headers.items()), reply.content)


class Rehearsal:
    """`harness.host.Host`, without a machine."""

    def __init__(self, api: Api, database: TestDatabase, folder: Path, rules: Path) -> None:
        self.api, self.database, self.folder = api, database, folder
        self.now = START
        self._second = START
        self.processes: list[Process] = []
        self.sent: dict[str, list[int]] = {}
        self.stopped: set[str] = set()
        self.done: list[str] = []
        self.closing = False
        api.now_ms[:] = [self.now]
        for name in ("telemetry", "spool", "anchors", "alerts", "truth", "log"):
            (folder / name).mkdir(parents=True, exist_ok=True)
        (folder / "alerts" / "alerts.jsonl").touch()
        self.clock = lambda: self.now
        self.spools = {
            n: Spool(folder / "spool" / f"{n}.jsonl", n, self.clock) for n in SOURCES[1:]
        }
        self._table = TableSource(database.dsn("collector_ro"))
        sources = {"api": self._table} | {
            n: SpoolSource(folder / "spool" / f"{n}.jsonl") for n in SOURCES[1:]
        }
        self.collector = Collector(
            sources, folder / "telemetry", folder / "anchors", self.spools["collector"].append,
            self.clock,
        )  # fmt: skip
        loaded, refused = load_rules(rules)
        assert (len(loaded), refused) == (12, [])
        self.feed = Feed(folder / "telemetry")
        self.runner = Runner(Engine(loaded), self.feed, folder / "alerts")
        issuer = issuer_app(api.issuer, KEY)
        self.clients = {}
        for service, address in ADDRESS.items():
            at = (address, 50000)
            self.clients[service, "api"] = TestClient(api.app, client=at)
            self.clients[service, "idp"] = TestClient(issuer, client=at)
        self._beat = {"api": table_writer(api.deps.door_pool)} | {
            n: lambda name, s=s: s.append(name, actor_type="Service")
            for n, s in self.spools.items()
        }
        for source in SOURCES:
            self._beat[source]("source.start")

    # time -----------------------------------------------------------------------------------------

    def wait(self, seconds: float) -> None:
        """Let time pass: people, attack, heartbeats, collector and engine go on."""
        end = self.now + int(seconds * 1000)
        while True:
            alive = [p for p in self.processes if p.code is None]
            due = min([p.wake for p in alive] + [self._second + 1000, end])
            if due > end or (due == end and self.now == end):
                break
            self.now = max(self.now, due)
            self.api.now_ms[:] = [self.now]
            if self.now >= self._second + 1000:
                self._second += 1000
                self._every_second()
            for process in [p for p in alive if p.wake <= self.now]:
                process.step()
            if self.now >= end and not any(
                p.code is None and p.wake <= end for p in self.processes
            ):
                break

    def _every_second(self) -> None:
        if (self._second - START) % 10_000 == 0:
            for source in SOURCES:
                if source not in self.stopped:
                    self._beat[source]("heartbeat")
        if "collector" not in self.stopped:
            self.collector.poll()
            if (self._second - START) % 60_000 == 0:
                self.collector.check()
        self.runner.step(self.now, self.feed.poll())

    # the guard ------------------------------------------------------------------------------------

    def guard(self, url: str, action: str, sent: int = 0, recent: int = 0) -> None:
        world = World(
            kill_file=False, env_names=frozenset({"PATH"}),
            resolve=lambda host: [NAMES[host]], challenge=lambda *_: True,
        )  # fmt: skip
        verdict = authorise(SCOPE, Attempt(url, action, self.now // 1000, sent, recent), world)
        if not verdict.allowed:
            raise Refused(verdict)

    # what the harness asks of its host ------------------------------------------------------------

    def script(self, name: str, *args: str) -> None:
        self.done.append(" ".join((name, *args)))

    def inside(self, service: str, *args: str, text: str = "", quiet: bool = False) -> str:
        module, rest = (args[2], list(args[3:])) if args[:2] == ("python", "-m") else ("psql", [])
        options = dict(zip(rest[::2], rest[1::2], strict=False))
        if module == "roe.client":
            self.guard("http://api:8000/", options["--action"])
            return "allowed"
        if module == "harness.clock":
            return str(self.now)
        if module == "harness.attack":
            self._open(options)
            return ""
        if module == "witness.main":
            return self._witness(rest[0], json.loads(text), "--draft" in rest)
        if module == "scenarios.steps.in_api":
            orders = json.loads(text)
            with psycopg.connect(self.database.dsn("payables_app"), autocommit=True) as conn:
                return json.dumps(
                    in_api.hide(conn, orders["variant"], orders["request_ids"], orders["last"])
                )
        if module == "harness.approve":
            return approval_code(KEY, options["--plan"]) + "\n"
        assert module == "psql"
        rows = self.database.rows("SELECT rolname, rolbypassrls FROM pg_roles ORDER BY 1")
        return json.dumps([list(r.values()) for r in rows if r["rolname"].startswith("payables_")])

    def start(self, service: str, *args: str) -> Process:
        module, rest = args[2], list(args[3:])
        if module == "harness.people":
            options = dict(zip(rest[1::2], rest[2::2], strict=False))
            return Process(self, lambda p: self._people(p, options))
        options = dict(zip(rest[::2], rest[1::2], strict=False))
        if module == "harness.attack":
            return Process(self, lambda p: self._phase(p, service, options))
        assert module == "harness.probe"
        return Process(self, lambda p: self._probe(p, service, options))

    def compose(self, verb: str, service: str) -> None:
        if verb == "stop":
            self._beat[service]("source.stop")
            if service == "collector":
                self.collector.poll()  # it ships its own last event before it ends
            self.stopped.add(service)
        else:
            self.stopped.discard(service)
            self._beat[service]("source.start")

    def running(self) -> list[str]:
        return sorted({"api", "db", "idp", "collector", "respond"} - self.stopped)

    def contain(self, alert_id: str, code: Callable[[str], str]) -> bool:
        self.wait(0.3)  # a command in a container takes a moment
        alert = find_alert(self.folder / "alerts" / "alerts.jsonl", alert_id)
        assert alert is not None
        work = Containment(
            self.database.dsn("payables_respond"), self.spools["respond"], lambda: KEY, self.clock
        )
        plan = work.propose(alert)
        return work.apply(plan, code(plan.id), "u-t1-admin")

    def record(self, run: str) -> dict[str, Any]:
        return dict(json.loads((self._run(run) / "record.json").read_text()))

    def save_record(self, run: str, record: Any) -> None:
        (self._run(run) / "record.json").write_text(json.dumps(record))

    def flag(self, run: str, name: str) -> None:
        (self._run(run) / name).touch()

    def lines(self, name: str) -> list[dict[str, Any]]:
        path = self.folder / name
        return [json.loads(x) for x in path.read_text().splitlines()] if path.exists() else []

    def now_ms(self) -> int:
        return self.now

    # inside the containers ------------------------------------------------------------------------

    def _run(self, run: str) -> Path:
        folder = self.folder / "runs" / run
        folder.mkdir(parents=True, exist_ok=True)
        return folder

    def _lab(self, process: Process, run: str, service: str, action: str) -> GuardedLab:
        return GuardedLab(
            Client(self, run, service), action, self._run(run), self.api.log_file,
            sleep=process.sleep, clock=lambda: self.now / 1000,
        )  # fmt: skip

    def _ids(self, seed: int) -> dict[str, list[str]]:
        dsn = self.database.dsn("harness_ro")
        with psycopg.connect(dsn, autocommit=True) as conn:
            ids = choose(conn, seed)
            for tenant in ("t1", "t2", "t3"):
                rows = conn.execute(
                    "SELECT id FROM vendor WHERE tenant = %s ORDER BY id", (tenant,)
                ).fetchall()
                ids[f"vendor_{tenant}"] = [r[0] for r in rows]
        return ids

    def _people(self, process: Process, options: dict[str, str]) -> int:
        seed, run = int(options["--seed"]), options["--run"]
        plan = yaml.safe_load((ROOT / "scenarios" / "benign-row.yaml").read_text())
        lab = self._lab(process, run, "harness", "HEALTH")
        crowd = benign.Crowd(lab, self._ids(seed), seed)
        stop = self._run(run) / "people.stop"
        benign.play(crowd, lab, benign.row_schedule(seed, 3600, plan), stop.exists)
        return 1 if crowd.failed else 0

    def _open(self, options: dict[str, str]) -> None:
        record = attack.new_record(
            options["--run"], options["--attack"], int(options["--seed"]), False
        )
        attack.saver(self._run(options["--run"]) / "record.json")(record)

    def _phase(self, process: Process, service: str, options: dict[str, str]) -> int:
        run, name = options["--run"], options["--phase"]
        scenario = split_attack(options["--attack"])[0]
        action = "HEALTH" if name.startswith("twin") else scenario
        record = self.record(run)
        if record["error"]:
            return 1
        lab = self._lab(process, run, service, action)
        save = attack.saver(self._run(run) / "record.json")
        attack.play(lab, record, name, self._ids(int(options["--seed"])), save)
        return 1 if record["error"] else 0

    def _probe(self, process: Process, service: str, options: dict[str, str]) -> int:
        run = options["--run"]
        lab = self._lab(process, run, service, split_attack(options["--attack"])[0])
        stop = self._run(run) / "probe.stop"
        for one in probe.probes(lab, self.record(run)["marker"], stop.exists):
            process.out.append(json.dumps(one))
        return 0

    def _witness(self, command: str, orders: dict[str, Any], draft: bool) -> str:
        first = self.folder / "truth" / "before.json"
        dsn = self.database.dsn("harness_ro")
        with psycopg.connect(dsn, autocommit=True, row_factory=dict_row) as conn:
            if command == "before":
                state = witness.read_state(conn, orders["marker"], ())
                first.write_text(json.dumps(vars(state), default=list))
                return ""
            record = orders["record"]
            ids = [r["request_id"] for r in record["requests"]]
            after = witness.read_state(conn, record["marker"], ids)
        before = State(**json.loads(first.read_text()))
        return json.dumps(truth(orders["identity"], record, before, after, self._canaries()))

    def _canaries(self) -> frozenset[str]:
        from payables.seed import canary_list, make_seed

        return frozenset(canary_list(make_seed(1)).split())

    def close(self) -> None:
        """What still waits (a probe that nobody stopped) ends, so that no thread outlives the run."""
        self.closing = True
        for process in [p for p in self.processes if p.code is None]:
            process.step()
            process.join(10)
        self.runner.close()
        self._table.close()


@contextmanager
def rehearsal(api: Api, database: TestDatabase, folder: Path) -> Iterator[Rehearsal]:
    world = Rehearsal(api, database, folder, ROOT / "rules")
    try:
        yield world
    finally:
        world.close()
