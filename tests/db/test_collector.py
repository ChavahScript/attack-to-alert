"""T1.22: the collector (SPEC 9.4) over the audit table and a spool file."""

from __future__ import annotations

import ast
import json
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from tests.support import ROOT, Api, TestDatabase, needs, running_api

needs("collector/run.py", "payables/app.py", "payables/heartbeat.py")

from collector.run import WALK_EVERY, Collector  # noqa: E402
from collector.sources import SpoolSource, TableSource  # noqa: E402
from payables.events import canonical, event_uid  # noqa: E402
from payables.heartbeat import INTERVAL, Heartbeat  # noqa: E402
from payables.spool import Spool  # noqa: E402

pytestmark = pytest.mark.db


class Bench:
    def __init__(self, database: TestDatabase, folder: Path) -> None:
        self.database, self.folder = database, folder
        self.table = TableSource(database.dsn("collector_ro"))
        self.now = 1806278400000
        self.spool = Spool(folder / "idp.jsonl", "idp", lambda: self.now)
        self.reported: list[tuple[str, str]] = []
        self.start()

    def start(self) -> Collector:
        """A new process: nothing is carried over but the files."""
        self.collector = Collector(
            {"api": self.table, "idp": SpoolSource(self.folder / "idp.jsonl")},
            self.folder / "telemetry",
            self.folder / "anchors",
            lambda name, **fields: self.reported.append((name, fields["resource_uid"])),
            lambda: self.now + 900,
        )
        return self.collector

    def shipped(self, name: str = "api") -> list[dict[str, Any]]:
        path = self.folder / "telemetry" / f"{name}.jsonl"
        return [json.loads(x) for x in path.read_text().splitlines()] if path.exists() else []

    def stored(self) -> list[int]:
        rows = self.database.rows("SELECT sequence FROM audit_event ORDER BY sequence")
        return [r["sequence"] for r in rows]

    def whole(self) -> bool:
        return [e["sequence"] for e in self.shipped()] == self.stored()


@pytest.fixture
def bench(database: TestDatabase, tmp_path: Path) -> Iterator[Bench]:
    made = Bench(database, tmp_path)
    yield made
    made.table.close()


def ask(api: Api, count: int) -> None:
    for _ in range(count):
        assert api.call("u-t1-clerk", "GET", "/v1/invoices").status_code == 200


def test_t1_22_ships_every_event_once(api: Api, bench: Bench) -> None:
    for _ in range(3):
        ask(api, 2)
        bench.collector.poll()
        bench.collector.poll()
    assert len(bench.shipped()) >= 18
    assert bench.whole()
    assert bench.reported == []
    assert not (bench.folder / "telemetry" / "quarantine.jsonl").exists()
    for event in bench.shipped():
        assert len(event) == 24
        assert event["uid"] == event_uid("api", event["sequence"])
        assert event["logged_time"] == bench.now + 900


def test_t1_22_lines_are_in_canonical_form(api: Api, bench: Bench) -> None:
    ask(api, 1)
    bench.collector.poll()
    for line in (bench.folder / "telemetry" / "api.jsonl").read_bytes().splitlines():
        assert canonical(json.loads(line)) == line


def test_t1_22_restart_neither_loses_nor_doubles(api: Api, bench: Bench) -> None:
    ask(api, 2)
    bench.collector.poll()
    bench.collector.check()
    ask(api, 2)
    bench.start().poll()
    ask(api, 2)
    bench.start().poll()
    bench.start().poll()
    assert bench.whole()
    assert bench.reported == []


def test_t1_22_killed_in_the_middle_of_a_line(api: Api, bench: Bench) -> None:
    ask(api, 4)
    bench.collector.poll()
    path = bench.folder / "telemetry" / "api.jsonl"
    data = path.read_bytes()
    for cut in (1, 40, len(data.splitlines(keepends=True)[-1])):
        path.write_bytes(data[:-cut])
        bench.start().poll()
        assert path.read_bytes() == data
    assert bench.reported == []


def test_t1_22_a_gap_is_reported(api: Api, bench: Bench) -> None:
    ask(api, 2)
    bench.collector.poll()
    ask(api, 2)
    newest = max(bench.stored())
    with bench.database.admin() as conn:
        conn.execute("DELETE FROM audit_event WHERE sequence = %s", (newest - 2,))
    bench.collector.poll()
    assert ("collector.gap", "api") in bench.reported
    assert bench.whole(), "what is there is shipped"


def test_t1_22_an_event_deleted_after_it_was_read(api: Api, bench: Bench) -> None:
    ask(api, 3)
    bench.collector.poll()
    bench.collector.check()
    assert bench.reported == []
    with bench.database.admin() as conn:
        conn.execute("DELETE FROM audit_event WHERE sequence = 2")
    bench.collector.poll()
    bench.collector.check()
    assert ("chain.broken", "api") in bench.reported
    assert WALK_EVERY <= 60


def test_t1_22_an_event_edited_after_it_was_read(api: Api, bench: Bench) -> None:
    ask(api, 2)
    bench.collector.poll()
    with bench.database.admin() as conn:
        conn.execute(
            "UPDATE audit_event SET event = replace(event::text, 'u-t1-clerk', 'u-t1-admin')::json"
            " WHERE sequence = 2"
        )
    bench.collector.check()
    assert ("chain.broken", "api") in bench.reported


@pytest.mark.parametrize("restart", [False, True])
@pytest.mark.parametrize("head", [False, True])
def test_t1_22_the_tail_cut_off(api: Api, bench: Bench, restart: bool, head: bool) -> None:
    ask(api, 4)
    bench.collector.poll()
    bench.collector.check()
    with bench.database.admin() as conn:
        conn.execute("DELETE FROM audit_event WHERE sequence > 9")
        if head:
            conn.execute(
                "UPDATE audit_head SET sequence = 9,"
                " hash = (SELECT hash FROM audit_event WHERE sequence = 9)"
            )
    if restart:
        bench.start()
    bench.collector.poll()
    bench.collector.check()
    kinds = {name for name, _ in bench.reported}
    assert "chain.truncated" in kinds or "chain.broken" in kinds


def test_t1_22_a_chain_rewritten_after_it_was_anchored(api: Api, bench: Bench) -> None:
    """The stored chain looks whole again; only the anchor outside shows the difference."""
    import hashlib

    ask(api, 4)
    bench.collector.poll()
    bench.collector.check()
    with bench.database.admin() as conn:
        rows = conn.execute("SELECT sequence, event::text FROM audit_event ORDER BY 1").fetchall()
        previous = bytes(32)
        for row in rows:
            text = row["event"].replace("u-t1-clerk", "u-t1-admin")
            digest = hashlib.sha256(previous + text.encode()).digest()
            conn.execute(
                "UPDATE audit_event SET event = %s::json, prev_hash = %s, hash = %s"
                " WHERE sequence = %s",
                (text, previous.hex(), digest.hex(), row["sequence"]),
            )
            previous = digest
        conn.execute("UPDATE audit_head SET hash = %s", (previous.hex(),))
    bench.start().poll()
    bench.collector.check()
    assert ("chain.broken", "api") in bench.reported


def test_t1_22_anchors_hold_source_sequence_and_hash(api: Api, bench: Bench) -> None:
    ask(api, 1)
    bench.collector.poll()
    bench.collector.check()
    lines = (bench.folder / "anchors" / "api.jsonl").read_text().splitlines()
    last = bench.database.rows("SELECT sequence, hash FROM audit_event ORDER BY 1 DESC LIMIT 1")[0]
    assert json.loads(lines[-1]) == {"source": "api", **last}


def test_t1_22_an_anchor_at_every_hundredth_event(api: Api, bench: Bench) -> None:
    ask(api, 70)
    bench.collector.poll()
    lines = (bench.folder / "anchors" / "api.jsonl").read_text().splitlines()
    anchored = [json.loads(line)["sequence"] for line in lines]
    assert [n for n in range(100, max(bench.stored()) + 1, 100) if n not in anchored] == []


def test_t1_22_a_spool_source(bench: Bench) -> None:
    for _ in range(5):
        bench.spool.append("heartbeat", actor_type="Service")
    bench.collector.poll()
    assert [e["sequence"] for e in bench.shipped("idp")] == [1, 2, 3, 4, 5]
    path = bench.folder / "idp.jsonl"
    lines = path.read_bytes().splitlines(keepends=True)
    path.write_bytes(b"".join(lines[:1] + lines[2:]))
    bench.collector.check()
    assert ("chain.broken", "idp") in bench.reported


def test_t1_22_a_spool_source_with_a_gap(bench: Bench) -> None:
    for _ in range(3):
        bench.spool.append("heartbeat", actor_type="Service")
    bench.collector.poll()
    for _ in range(3):
        bench.spool.append("heartbeat", actor_type="Service")
    path = bench.folder / "idp.jsonl"
    lines = path.read_bytes().splitlines(keepends=True)
    path.write_bytes(b"".join(lines[:4] + lines[5:]))
    bench.collector.poll()
    assert ("collector.gap", "idp") in bench.reported


def test_t1_22_what_does_not_fit_goes_to_quarantine(bench: Bench) -> None:
    bench.spool.append("heartbeat", actor_type="Service", resource_uid="x")
    bench.spool.append("heartbeat", actor_type="Service", count="three")
    bench.spool.append("heartbeat", actor_type="Service")
    bench.collector.poll()
    quarantine = bench.folder / "telemetry" / "quarantine.jsonl"
    assert len(quarantine.read_text().splitlines()) == bench.collector.quarantined == 1
    assert [e["sequence"] for e in bench.shipped("idp")] == [1, 3]
    bench.start().poll()
    assert len(quarantine.read_text().splitlines()) == 1


def test_t1_22_a_stopped_database_is_no_finding(bench: Bench, api: Api) -> None:
    ask(api, 1)
    bench.collector.poll()
    with bench.database.admin() as conn:
        conn.execute("REVOKE SELECT ON audit_event FROM collector_ro")
        bench.collector.poll()
        bench.collector.check()
        conn.execute("GRANT SELECT ON audit_event TO collector_ro")
    ask(api, 1)
    bench.collector.poll()
    assert bench.reported == []
    assert bench.whole()


# Heartbeat ----------------------------------------------------------------------------------------


def test_t1_22_heartbeat_every_ten_seconds() -> None:
    assert INTERVAL == 10
    written: list[str] = []
    beat = Heartbeat(written.append, interval=0.05)
    beat.start()
    time.sleep(0.3)
    beat.stop()
    assert written[0] == "source.start"
    assert written[-1] == "source.stop"
    assert 3 <= written[1:-1].count("heartbeat") == len(written) - 2
    time.sleep(0.15)
    assert written[-1] == "source.stop", "no beat after the stop"


def test_t1_22_a_heartbeat_survives_a_failed_write() -> None:
    calls: list[str] = []

    def write(name: str) -> None:
        calls.append(name)
        if calls.count("heartbeat") == 1:
            raise OSError("the database is away")

    beat = Heartbeat(write, interval=0.03)
    beat.start()
    time.sleep(0.3)
    beat.stop()
    assert calls.count("heartbeat") > 2


@pytest.mark.parametrize(
    "path", ["payables/main.py", "idp/issuer.py", "respond/main.py", "collector/run.py"]
)
def test_t1_22_four_sources_beat(path: str) -> None:
    names = {
        n.id for n in ast.walk(ast.parse((ROOT / path).read_text())) if isinstance(n, ast.Name)
    }
    assert "Heartbeat" in names


def test_t1_22_the_api_beats_into_its_table(database: TestDatabase, tmp_path: Path) -> None:
    from payables.heartbeat import table_writer

    with running_api(database, tmp_path) as api:
        write = table_writer(api.deps.pool)
        for name in ("source.start", "heartbeat", "source.stop"):
            write(name)
        found = api.events()
    assert [e["activity_name"] for e in found] == ["source.start", "heartbeat", "source.stop"]
    assert {e["log_name"] for e in found} == {"api"}
    assert {e["actor_type"] for e in found} == {"Service"}
