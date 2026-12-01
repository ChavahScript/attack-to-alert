"""The meaning of a rule, computed from the whole set of events (SPEC 10.4, 10.5, 10.9).

Slow, over the whole set, no state, no order of arrival. This file is the definition in code; the
streaming modules are written without sight of it and compared with it. It imports no other file of
the engine, so a fault in one of them cannot hide in both.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field

FUTURE_LIMIT = 60_000


@dataclass(frozen=True)
class Event:
    uid: str
    log_name: str
    time: int
    logged_time: int
    fields: Mapping[str, object] = field(hash=False)


@dataclass(frozen=True)
class FiringPoint:
    rule_id: str
    group: tuple[str, ...]
    time: int


@dataclass(frozen=True)
class Rule:
    """`kind` is single, event_count, value_count, temporal_ordered, absent_before or absent_after.

    `steps` are the predicates: one for a single rule, any number for a count (an event counts if it
    matches one of them), the steps in order, or (event, absent) for an absence. `group_by` holds
    the field names of each step, aliases resolved.
    """

    rule_id: str
    kind: str
    steps: tuple[Callable[[Event], bool], ...]
    group_by: tuple[tuple[str, ...], ...] = ((),)
    timespan: int = 600_000
    threshold: int = 1
    value_field: str = ""
    report_by: tuple[str, ...] = ()


def admitted(events: Iterable[Event]) -> list[Event]:
    """The set: no event from the future, and of several copies the one that came first."""
    first: dict[str, Event] = {}
    for e in events:
        if e.time - e.logged_time <= FUTURE_LIMIT:
            first.setdefault(e.uid, e)
    return list(first.values())


def value_of(e: Event, name: str) -> object:
    head, dot, tail = name.partition(".")
    value = e.fields.get(head)
    if not dot:
        return value
    return value.get(tail) if isinstance(value, Mapping) else None


def text_of(value: object) -> str:
    """The text of a value; empty for what has none (missing, null, a list, a map)."""
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value) if isinstance(value, str | int) else ""


def group_of(e: Event, names: tuple[str, ...]) -> tuple[str, ...] | None:
    values = tuple(text_of(value_of(e, name)) for name in names)
    return values if all(values) else None


def nokey(rule: Rule, events: Iterable[Event]) -> int:
    """Matching events that belong to no group."""
    return sum(
        any(step(e) and group_of(e, names) is None for step, names in _sides(rule))
        for e in admitted(events)
        if rule.kind != "single"
    )


def firing_points(rule: Rule, events: Iterable[Event]) -> set[FiringPoint]:
    found = admitted(events)
    if rule.kind == "single":
        hits = [e for e in found if rule.steps[0](e)]
        return {
            FiringPoint(rule.rule_id, (e.log_name, text_of(value_of(e, "actor_uid"))), e.time)
            for e in hits
        }
    points = set()
    for e in found:
        for group in _groups(rule, e):
            # For each step, the events of the group that match it.
            members = [
                [x for x in found if step(x) and group_of(x, names) == group]
                for step, names in _sides(rule)
            ]
            if _fires(rule, e, members):
                reported = group_of(e, rule.report_by) if rule.report_by else group
                if reported is not None:
                    points.add(FiringPoint(rule.rule_id, reported, e.time))
    return points


def _sides(rule: Rule) -> list[tuple[Callable[[Event], bool], tuple[str, ...]]]:
    return list(zip(rule.steps, rule.group_by, strict=True))


def _groups(rule: Rule, e: Event) -> set[tuple[str, ...]]:
    """The groups in which `e` may be a firing point: by any step of a count, else by one step."""
    sides = _sides(rule)
    if rule.kind == "temporal_ordered":
        sides = sides[-1:]
    elif rule.kind.startswith("absent"):
        sides = sides[:1]
    groups = {group_of(e, names) for step, names in sides if step(e)}
    return {g for g in groups if g is not None}


def _fires(rule: Rule, e: Event, members: list[list[Event]]) -> bool:
    start, end = e.time - rule.timespan, e.time
    if rule.kind == "absent_after":
        return not any(e.time <= x.time <= e.time + rule.timespan for x in members[1])
    inside = [[x for x in step if start <= x.time <= end] for step in members]
    if rule.kind == "absent_before":
        return not inside[1]
    if rule.kind == "event_count":
        return len({x.uid for step in inside for x in step}) >= rule.threshold
    if rule.kind == "value_count":
        shown = {text_of(value_of(x, rule.value_field)) for step in inside for x in step}
        return len(shown - {""}) >= rule.threshold
    if rule.kind == "temporal_ordered":
        # The earliest event of each step that is not before the one chosen for the step before it.
        for step in inside[:-1]:
            later = [x.time for x in step if x.time >= start]
            if not later:
                return False
            start = min(later)
        return True
    raise ValueError(f"unknown kind: {rule.kind}")


def silence_points(
    rule_id: str,
    sources: Iterable[str],
    limit: int,
    heard: Iterable[tuple[str, int]],
    ticks: Iterable[int],
) -> set[FiringPoint]:
    """The first silent tick of each source after each time it was last heard (processing time)."""
    log, clock = list(heard), sorted(ticks)
    points = set()
    for source in sources:
        told: set[int] = set()
        for now in clock:
            last = max((t for s, t in log if s == source and t <= now), default=clock[0])
            if now - last > limit and last not in told:
                told.add(last)
                points.add(FiringPoint(rule_id, (source,), now))
    return points


def episodes(points: Iterable[FiringPoint], gap: int) -> list[tuple[tuple[str, ...], int, int]]:
    """(group, first, last) of the points of one rule; a step of more than `gap` starts a new one"""
    out: list[tuple[tuple[str, ...], int, int]] = []
    for group, time in sorted({(p.group, p.time) for p in points}):
        if out and out[-1][0] == group and time - out[-1][2] <= gap:
            out[-1] = (group, out[-1][1], time)
        else:
            out.append((group, time, time))
    return out
