"""The collector (SPEC 9.4): `python -m payables.boot collector.run`.

Once a second it ships what is new to `lab/run/telemetry/<source>.jsonl`. Every 60 s it walks each
stored chain from its first event, compares it with its own anchors, and then anchors the last event
it has read. Anchors are on a volume that is mounted into this container only.
"""

from __future__ import annotations

import json
import os
import time
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

from collector.chain import START, Finding, Point, Stored, advance, parse, walk
from collector.sources import Source, SpoolSource, TableSource, Unreachable
from payables import config
from payables.events import canonical, event_uid, problems
from payables.heartbeat import Heartbeat
from payables.spool import Spool

WALK_EVERY = 60.0
ANCHOR_EVERY = 100
QUARANTINE = "quarantine.jsonl"


class Collector:
    def __init__(
        self,
        sources: Mapping[str, Source],
        telemetry: Path,
        anchors: Path,
        report: Callable[..., object],
        clock: Callable[[], int],
    ) -> None:
        self._sources = sources
        self._telemetry = telemetry
        self._anchors = anchors
        self._report = report
        self._clock = clock
        self._reported: set[tuple[str, Finding]] = set()
        self.quarantined = 0
        telemetry.mkdir(parents=True, exist_ok=True)
        anchors.mkdir(parents=True, exist_ok=True)
        # None until the stored hash at the position has been read again after a start.
        self._position: dict[str, Point | None] = dict.fromkeys(sources)
        self._shipped = {name: self._last_shipped(name) for name in sources}

    def poll(self) -> None:
        """Ship what is new from every source."""
        for name, source in self._sources.items():
            try:
                self._poll(name, source)
            except Unreachable:
                continue

    def check(self) -> None:
        """Walk every stored chain against the outside anchors, then anchor the last event read."""
        for name, source in self._sources.items():
            try:
                rows = source.rows(1)
            except Unreachable:
                continue
            position = self._position[name]
            known = self.anchors(name) + ([position] if position else [])
            self._tell(name, walk(rows, known))
            if position is not None:
                self._anchor(name, position)

    def anchors(self, name: str) -> list[Point]:
        return load_anchors(self._anchors / f"{name}.jsonl")

    def _poll(self, name: str, source: Source) -> None:
        position = self._position[name]
        if position is None:
            position = self._resume(name, source)
            self._position[name] = position
        batch = advance(position, source.rows(position.sequence))
        self._tell(name, batch.findings)
        for row in batch.rows:
            self._ship(name, row)
            if row.sequence % ANCHOR_EVERY == 0:
                self._anchor(name, Point(row.sequence, row.hash))
        self._position[name] = batch.position

    def _resume(self, name: str, source: Source) -> Point:
        """After a start: the last number shipped, and the hash stored for it."""
        last = self._shipped[name]
        if last == 0:
            return START
        at = next((r for r in source.rows(last) if r.sequence == last), None)
        anchored = next((a for a in reversed(self.anchors(name)) if a.sequence == last), None)
        known = anchored.hash if anchored else (at.hash if at else "")
        return Point(last, known)

    def _ship(self, name: str, row: Stored) -> None:
        event = parse(row)
        full: Any = row.text.decode("utf-8", "replace")
        if event is not None:
            full = {
                **event,
                "uid": event_uid(name, row.sequence),
                "logged_time": self._clock(),
            }
        faults = problems(full) if event is not None else ["not a canonical event"]
        if event is not None and event.get("log_name") != name:
            faults.append("log_name is not the source")
        if not faults:
            _append(self._telemetry / f"{name}.jsonl", canonical(full))
            return
        self.quarantined += 1
        record = {"source": name, "sequence": row.sequence, "reasons": faults, "text": str(full)}
        _append(self._telemetry / QUARANTINE, canonical(record))

    def _anchor(self, name: str, point: Point) -> None:
        known = self.anchors(name)
        if point.sequence == 0 or (known and known[-1].sequence >= point.sequence):
            return
        record = {"source": name, "sequence": point.sequence, "hash": point.hash}
        _append(self._anchors / f"{name}.jsonl", canonical(record))

    def _tell(self, name: str, findings: list[Finding]) -> None:
        for finding in findings:
            if (name, finding) in self._reported:
                continue
            self._reported.add((name, finding))
            self._report(
                finding.kind,
                status="Failure",
                actor_type="Service",
                resource_type="source",
                resource_uid=name,
                unmapped={"sequence": finding.sequence},
            )

    def _last_shipped(self, name: str) -> int:
        """The own last position: what the telemetry and quarantine files already hold."""
        last = 0
        for line in _lines(self._telemetry / f"{name}.jsonl"):
            last = max(last, line["sequence"])
        for line in _lines(self._telemetry / QUARANTINE):
            if line["source"] == name:
                last = max(last, line["sequence"])
        return last


def load_anchors(path: Path) -> list[Point]:
    return [Point(line["sequence"], line["hash"]) for line in _lines(path)]


def _lines(path: Path) -> list[dict[str, Any]]:
    """The complete lines. A line cut off by a crash is removed, so that it is written again."""
    if not path.exists():
        return []
    data = path.read_bytes()
    whole = data.rfind(b"\n") + 1
    if whole < len(data):
        with path.open("r+b") as file:
            file.truncate(whole)
    return [json.loads(line) for line in data[:whole].splitlines()]


def _append(path: Path, line: bytes) -> None:
    with path.open("ab") as file:
        file.write(line + b"\n")
        file.flush()
        os.fsync(file.fileno())


def main() -> None:
    spool = Spool(config.RUN / "spool" / "collector.jsonl", "collector", config.clock_ms)
    table = TableSource(config.database_dsn("collector_ro"))
    sources: dict[str, Source] = {
        "api": table,
        **{n: SpoolSource(config.RUN / "spool" / f"{n}.jsonl") for n in ("idp", "respond")},
        "collector": SpoolSource(config.RUN / "spool" / "collector.jsonl"),
    }
    collector = Collector(
        sources, config.RUN / "telemetry", config.RUN / "anchors", spool.append, config.clock_ms
    )
    heartbeat = Heartbeat(lambda name: spool.append(name, actor_type="Service"))
    heartbeat.start()
    next_check = time.monotonic() + WALK_EVERY
    try:
        while True:
            collector.poll()
            if time.monotonic() >= next_check:
                collector.check()
                next_check = time.monotonic() + WALK_EVERY
            time.sleep(1.0)
    finally:
        # Ship the stop event too, so that a planned stop can be told from a broken one.
        heartbeat.stop()
        collector.poll()
        table.close()


if __name__ == "__main__":
    main()
