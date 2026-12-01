"""The engine over a stream, and the I/O around it (SPEC 10.5, 10.9).

`Engine` is pure: events and ticks go in, changes come out, the end is `finish()`. Around it are the
tail of the telemetry files, the clock, and the output. The clock is read once a second and recorded
in `ticks.jsonl` together with how much of each telemetry file had been read. These two are all the
state there is: the same ticks over the same telemetry give the same output to the byte. A start
after a crash replays them, checks the output that exists, and goes on from there.

    python -m payables.boot engine.run                     in the lab
    python -m engine.run --run FOLDER --out FOLDER --replay over a recorded run
"""

from __future__ import annotations

import argparse
import json
import os
import signal
import sys
import threading
import time
from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path
from typing import Any

from engine.absence import AbsenceRule, Silence
from engine.load import SOURCES, Rule, load_rules
from engine.match import lookup
from engine.store import Caps, Change, Event, Group, Item, Store
from engine.window import WindowRule, because, watermark

LATENESS: Mapping[str, int] = dict.fromkeys(SOURCES, 5_000)
LIVE = 30_000  # a source that was heard from at most this long ago holds the watermark
BACKFILL_EVERY = 300_000
RECORD_EVERY = 600_000  # one record of a kind for each rule
MOST_EVIDENCE = 50
ATTACK_VERSION = "20.1"
DONE, INVALID = 0, 65

_ENTITIES = {
    "actor_uid": "actor",
    "session_uid": "session",
    "src_ip": "source_address",
    "resource_uid": "object",
    "unmapped.route": "route",
}

State = WindowRule | AbsenceRule


class Engine:
    def __init__(
        self,
        rules: Iterable[Rule],
        lateness: Mapping[str, int] = LATENESS,
        caps: Caps | None = None,
    ) -> None:
        self.store = Store()
        self.counts: Counter[str] = Counter()  # quarantined, duplicate, conflict
        self.states: dict[str, State] = {}
        self.silences: dict[str, Silence] = {}
        self._lateness = lateness
        self._last: dict[str, int] = {}  # largest event time of a source
        self._heard: dict[str, int] = {}  # latest logged time of a source
        self._now: int | None = None
        self._backfilled: int | None = None
        self._records: list[dict[str, Any]] = []
        self._raised: dict[tuple[str, str], int] = {}
        shared = caps or Caps()
        for rule in rules:
            if rule.kind == "silence":
                self.silences[rule.id] = Silence(rule)
            else:
                kind = AbsenceRule if rule.kind.startswith("absence") else WindowRule
                self.states[rule.id] = kind(rule, self.store, shared)

    def push(self, event: Event) -> list[Change]:
        """One event, in the order of arrival."""
        verdict = self.store.take(event)
        if verdict != "new":
            self._refuse(verdict, event)
            return []
        changes = []
        for state in self.states.values():
            changes += self._match(state, event)
        source = event.log_name
        for silence in self.silences.values():
            silence.heard(source, event.logged_time)
        self._last[source] = max(event.time, self._last.get(source, event.time))
        self._heard[source] = max(event.logged_time, self._heard.get(source, event.logged_time))
        for state in self.states.values():
            if source in state.rule.sources:
                changes += self._advance(state)
        return changes

    def tick(self, now: int) -> list[Change]:
        """The clock, once a second. It decides silence, which sources are live, and backfill."""
        self._now = now
        changes = [c for silence in self.silences.values() for c in silence.tick(now)]
        for state in self.states.values():
            changes += self._advance(state)
        if self._backfilled is None:
            self._backfilled = now
        if now - self._backfilled >= BACKFILL_EVERY:
            self._backfilled = now
            changes += self.backfill()
        return changes

    def backfill(self) -> list[Change]:
        """Recompute the dirty groups from the store."""
        states = self.states.values()
        return [c for s in states for group in sorted(s.dirty()) for c in s.recompute(group)]

    def finish(self) -> list[Change]:
        """The end of the stream: nothing more can come, so nothing is left open."""
        end = float("inf")
        changes = [c for state in self.states.values() for c in state.settle(end)]
        changes += self.backfill()
        changes += [c for state in self.states.values() for c in state.advance(end)]
        return changes + [c for s in self.silences.values() for c in s.episodes.close(end)]

    def episodes(self) -> dict[str, list[tuple[Group, int, int]]]:
        """By rule: (group, first, last), sorted."""
        return {i: s.episodes.final() for i, s in (self.states | self.silences).items()}

    def nokey(self) -> dict[str, int]:
        return {i: s.nokey for i, s in self.states.items()}

    def watermark(self, rule_id: str) -> float:
        return self.states[rule_id].watermark

    def take_records(self) -> list[dict[str, Any]]:
        """What the engine has to say about itself since the last call."""
        taken, self._records = self._records, []
        return taken

    def alert(self, change: Change, logged_time: int, detect_time: int) -> dict[str, Any]:
        """The record of a change. `logged_time` is of the event, or the tick, that caused it."""
        rule = (self.states | self.silences)[change.rule_id].rule
        evidence = self._evidence(change)
        return {
            "alert_id": change.alert_id,
            "rule_id": rule.id,
            "rule_name": rule.name,
            "rule_author": rule.author,
            "rule_license": rule.license,
            "level": rule.level,
            "change": change.kind,
            "late": change.late,
            "merged": change.merged,
            "group": list(change.group),
            "entities": self._entities(rule, change.group, evidence),
            "first_time": change.first_time,
            "last_time": change.last_time,
            "evidence_uids": [i.uid for i in evidence],
            "logged_time": logged_time,
            "detect_time": detect_time,
            "attack": rule.attack,
            "attack_version": ATTACK_VERSION,
        }

    def _match(self, state: State, event: Event) -> list[Change]:
        changes = []
        for step, wanted in enumerate(state.rule.steps):
            if not wanted.matches(event):
                continue
            if isinstance(state, AbsenceRule):
                changes += state.push(event, step == 1)
            else:
                changes += state.push(event, step)
                break  # in a count an event is there once, in an ordered rule it serves one step
        for kind in sorted(state.capped):
            self._raise(kind, state.rule.id, event.logged_time)
        state.capped.clear()
        return changes

    def _advance(self, state: State) -> list[Change]:
        now = self._now
        live = [
            s
            for s in state.rule.sources
            if s in self._heard and (now is None or now - self._heard[s] <= LIVE)
        ]
        return state.advance(watermark(self._last, self._lateness, live, state.watermark))

    def _refuse(self, verdict: str, event: Event) -> None:
        self.counts[verdict] += 1
        if verdict == "future":
            record = {"record": "quarantined", "uid": event.uid, "time": event.time}
            self._records.append({**record, "logged_time": event.logged_time})
        elif verdict == "conflict" and ("conflict", event.uid) not in self._raised:
            self._raised["conflict", event.uid] = event.logged_time
            record = {"record": "uid_conflict", "uid": event.uid}
            self._records.append({**record, "logged_time": event.logged_time})

    def _raise(self, kind: str, rule_id: str, at: int) -> None:
        last = self._raised.get((kind, rule_id))
        if last is None or at - last >= RECORD_EVERY:
            self._raised[kind, rule_id] = at
            self._records.append({"record": kind, "rule_id": rule_id, "logged_time": at})

    def _evidence(self, change: Change) -> list[Item]:
        """The events that make the firing points of the episode true, earliest first."""
        state = self.states.get(change.rule_id)
        if state is None:
            return []
        found: dict[str, Item] = {}
        for point in state.episodes.points(change.group):
            if len(found) >= MOST_EVIDENCE:
                break
            if not change.first_time <= point <= change.last_time:
                continue
            if isinstance(state, AbsenceRule):
                uids = state.support[change.group, point]
                found |= {uid: Item(point, uid, 0) for uid in uids}
            else:
                items = self.store.items(state.rule.id, change.group)
                found |= {i.uid: i for i in because(state.rule, items, point)}
        return sorted(found.values())[:MOST_EVIDENCE]

    def _entities(self, rule: Rule, group: Group, evidence: list[Item]) -> dict[str, list[str]]:
        """Who and what the alert names. First the group; then, but not for an absence, what the
        events of the last step say. What an absence names is a thing that is broken, and the people
        in its evidence are whoever came by."""
        if rule.kind == "silence":
            return {"source": list(group)}
        named = rule.report_by or rule.group_by[-1] or ("log_name", "actor_uid")
        found = {_ENTITIES[n]: {v} for n, v in zip(named, group, strict=True) if n in _ENTITIES}
        by_event: dict[str, set[str]] = {}
        if not rule.kind.startswith("absence"):
            for item in evidence:
                if item.step == rule.last_step:
                    self._name(self.store.event(item.uid), by_event)
        entities = {k: sorted(v - {""}) for k, v in (by_event | found).items()}
        return {k: v for k, v in entities.items() if v}

    def _name(self, event: Event, found: dict[str, set[str]]) -> None:
        about_source = event.fields.get("resource_type") == "source"
        for field, entity in _ENTITIES.items():
            value = lookup(event.fields, field)
            if isinstance(value, str):
                kind = "source" if entity == "object" and about_source else entity
                found.setdefault(kind, set()).add(value)


class Feed:
    """The telemetry files, one for each source. Lines are numbered from 1 by where they stand."""

    def __init__(self, folder: Path) -> None:
        self._folder = folder
        self._offset = dict.fromkeys(SOURCES, 0)
        self._lines: dict[str, list[bytes]] = {s: [] for s in SOURCES}  # read, not yet taken
        self._taken = dict.fromkeys(SOURCES, 0)

    def poll(self) -> dict[str, int]:
        """Read what is new, whole lines only. How many lines of each source were read in all."""
        for source, offset in self._offset.items():
            path = self._folder / f"{source}.jsonl"
            if not path.exists():
                continue
            with path.open("rb") as file:
                file.seek(offset)
                data = file.read()
            data = data[: data.rfind(b"\n") + 1]
            self._offset[source] = offset + len(data)
            self._lines[source] += data.splitlines()
        return {s: self._taken[s] + len(self._lines[s]) for s in SOURCES}

    def take(self, seen: Mapping[str, int]) -> list[Event | str]:
        """The events up to these counts, in the order in which the collector took them; a text in
        the place of a line that is not an event."""
        batch: list[tuple[int, Event | str]] = []
        for source in SOURCES:
            number = seen.get(source, 0) - self._taken[source]
            if not 0 <= number <= len(self._lines[source]):
                raise InvalidInput(f"{source}: the telemetry is shorter than the recorded ticks")
            lines, self._lines[source] = self._lines[source][:number], self._lines[source][number:]
            at = 0
            for place, line in enumerate(lines, start=self._taken[source] + 1):
                event = read_event(line, source) or f"{source}.jsonl:{place}"
                at = event.logged_time if isinstance(event, Event) else at
                batch.append((at, event))
            self._taken[source] += number
        return [event for _, event in sorted(batch, key=lambda b: b[0])]


class InvalidInput(Exception):
    pass


class Output:
    """A file that is written once. After a restart the lines that exist are made again, and have
    to be the same."""

    def __init__(self, path: Path) -> None:
        self._there = whole_lines(path, repair=True)
        self._file = path.open("ab")
        self._path = path

    def write(self, record: Mapping[str, Any]) -> None:
        line = _line(record)
        if self._there:
            if self._there.pop(0) != line:
                raise InvalidInput(f"{self._path} does not come from these ticks and rules")
            return
        self._file.write(line + b"\n")
        self._file.flush()

    def close(self) -> None:
        self._file.close()


class Runner:
    """One engine, its feed and its two output files."""

    def __init__(self, engine: Engine, feed: Feed, out: Path, refused: Sequence[str] = ()) -> None:
        out.mkdir(parents=True, exist_ok=True)
        self.engine, self._feed = engine, feed
        self._alerts = Output(out / "alerts.jsonl")
        self._health = Output(out / "health.jsonl")
        for line in refused:
            self._health.write({"record": "rule_refused", "text": line})

    def step(self, now: int, seen: Mapping[str, int]) -> None:
        for event in self._feed.take(seen):
            if isinstance(event, Event):
                self._write(self.engine.push(event), event.logged_time, now)
            else:
                self._health.write({"record": "line_refused", "text": event})
        self._write(self.engine.tick(now), now, now)

    def finish(self, now: int) -> None:
        self._write(self.engine.finish(), now, now)
        counts = {"nokey": self.engine.nokey(), **self.engine.counts}
        self._health.write({"record": "counts", **counts})

    def close(self) -> None:
        self._alerts.close()
        self._health.close()

    def _write(self, changes: list[Change], logged_time: int, now: int) -> None:
        for change in changes:
            self._alerts.write(self.engine.alert(change, logged_time, now))
        for record in self.engine.take_records():
            self._health.write(record)


def read_event(line: bytes, source: str) -> Event | None:
    try:
        record = json.loads(line)
    except (ValueError, RecursionError):
        return None
    if not isinstance(record, dict) or record.get("log_name") != source:
        return None
    uid, at, logged = (record.get(k) for k in ("uid", "time", "logged_time"))
    if not isinstance(uid, str) or type(at) is not int or type(logged) is not int:
        return None
    return Event(uid, source, at, logged, record)


def whole_lines(path: Path, repair: bool) -> list[bytes]:
    """The complete lines of a file. A line that a crash cut off does not count."""
    if not path.exists():
        return []
    data = path.read_bytes()
    whole = data[: data.rfind(b"\n") + 1]
    if repair and len(whole) < len(data):
        with path.open("r+b") as file:
            file.truncate(len(whole))
    return whole.splitlines()


def replay(runner: Runner, ticks: Iterable[Mapping[str, Any]]) -> int | None:
    """Go through recorded ticks. The last time, or None if there is none. An `end` finishes."""
    now = None
    for tick in ticks:
        now = int(tick["now"])
        runner.step(now, tick["seen"])
        if tick.get("end"):
            runner.finish(now)
    return now


def live(runner: Runner, feed: Feed, ticks: Path, stop: threading.Event) -> None:
    """Once a second until told to stop. A tick is on disk before anything follows from it."""
    with ticks.open("ab") as file:
        while True:
            last = stop.is_set()
            seen = feed.poll()
            now = time.time_ns() // 1_000_000
            tick = {"now": now, "seen": seen} | ({"end": True} if last else {})
            file.write(_line(tick) + b"\n")
            file.flush()
            os.fsync(file.fileno())
            runner.step(now, seen)
            if last:
                runner.finish(now)
                return
            stop.wait(1.0)


def _line(record: Mapping[str, Any]) -> bytes:
    text = json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return text.encode("utf-8", "surrogatepass")


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m engine.run")
    parser.add_argument("--rules", type=Path, default=Path("rules"))
    parser.add_argument("--run", type=Path, default=Path("lab/run"))
    parser.add_argument("--out", type=Path, help="default: the alerts folder of the run")
    parser.add_argument("--replay", action="store_true", help="recorded ticks only, to the end")
    args = parser.parse_args(argv)
    rules, refused = load_rules(args.rules)
    print(f"{len(rules)} rules loaded, {len(refused)} refused", file=sys.stderr)
    for line in refused:
        print(f"refused: {line}", file=sys.stderr)
    if not rules:
        return INVALID
    feed, ticks = Feed(args.run / "telemetry"), args.run / "ticks.jsonl"
    runner = Runner(Engine(rules), feed, args.out or args.run / "alerts", refused)
    stop = threading.Event()
    try:
        recorded = [json.loads(line) for line in whole_lines(ticks, repair=not args.replay)]
        feed.poll()
        ended = bool(recorded) and bool(recorded[-1].get("end"))
        if ended and not args.replay:
            raise InvalidInput(f"{ticks}: this stream was closed; a new lab has a new one")
        now = replay(runner, recorded)
        if args.replay:
            if now is not None and not ended:
                runner.finish(now)
            return DONE
        for number in (signal.SIGTERM, signal.SIGINT):
            signal.signal(number, lambda *_: stop.set())
        live(runner, feed, ticks, stop)
    except (InvalidInput, KeyError, ValueError) as error:
        print(f"engine: {error}", file=sys.stderr)
        return INVALID
    finally:
        runner.close()
    return DONE


if __name__ == "__main__":
    sys.exit(main())
