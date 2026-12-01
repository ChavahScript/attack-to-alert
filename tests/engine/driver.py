"""The engine as the tests see it: events in order of arrival in, changes and final episodes out.

Only `engine/run.py` and `engine/load.py` are touched. Expected values come from `engine/oracle.py`
with the predicates of `reference.py`, never from the engine.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

from engine import oracle
from engine.load import SOURCES, load_text
from engine.run import Engine
from engine.store import Caps, Change
from engine.store import Event as EngineEvent
from tests.engine import reference
from tests.engine.cases import S

Group = tuple[str, ...]
Points = set[tuple[Group, int]]
Episodes = list[tuple[Group, int, int]]


def engine_event(e: oracle.Event) -> EngineEvent:
    return EngineEvent(e.uid, e.log_name, e.time, e.logged_time, e.fields)


class Run:
    """One rule on one engine. Lateness in seconds, as in SPEC 10.10."""

    def __init__(self, text: str, lateness: int = 0, caps: Caps | None = None) -> None:
        self.text = text
        self.rule = load_text(text, "R99")
        allowed = dict.fromkeys(SOURCES, lateness * S)
        self.engine = Engine([self.rule], allowed, caps)
        self.changes: list[Change] = []
        self.steps: list[list[Change]] = []

    def push(self, event: oracle.Event) -> list[Change]:
        return self._keep(self.engine.push(engine_event(event)))

    def tick(self, now: int) -> list[Change]:
        return self._keep(self.engine.tick(now))

    def feed(self, events: Iterable[oracle.Event]) -> Run:
        for e in events:
            self.push(e)
        return self

    def finish(self) -> list[Change]:
        return self._keep(self.engine.finish())

    def _keep(self, changes: list[Change]) -> list[Change]:
        self.steps.append(changes)
        self.changes += changes
        return changes

    @property
    def state(self) -> Any:
        return (self.engine.states | self.engine.silences)["R99"]

    def points(self) -> Points:
        return {(p.group, p.time) for p in self.state.episodes.all_points()}

    def episodes(self) -> Episodes:
        return self.engine.episodes()["R99"]

    def dirty(self) -> set[Group]:
        return set(self.state.dirty())

    def records(self) -> list[dict[str, Any]]:
        return self.engine.take_records()


def oracle_points(text: str, events: Iterable[oracle.Event]) -> Points:
    rule = reference.load_text(text, "R99").rule
    assert rule is not None
    return {(p.group, p.time) for p in oracle.firing_points(rule, events)}


def oracle_episodes(text: str, events: Iterable[oracle.Event]) -> Episodes:
    rule = reference.load_text(text, "R99").rule
    assert rule is not None
    return oracle.episodes(oracle.firing_points(rule, events), rule.timespan)


def book(changes: Iterable[Change], gone: Mapping[str, Any] | None = None) -> dict[str, Change]:
    """The alerts that a reader of the changes alone would have at the end, by id."""
    alerts: dict[str, Change] = dict(gone or {})
    for c in changes:
        if c.kind == "OPEN":
            assert c.alert_id not in alerts, "an id is given once"
        else:
            assert c.alert_id in alerts, f"{c.kind} of an alert that was never opened"
        alerts[c.alert_id] = c
        if c.kind == "MERGE":
            assert c.merged is not None
            assert c.alert_id < c.merged, "the older id stays"
            del alerts[c.merged]
    return alerts
