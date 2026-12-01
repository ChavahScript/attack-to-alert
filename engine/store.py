"""What the engine keeps: events and episodes for ever, live groups for a while (SPEC 10.5 to 10.9).

`Store` takes every event once and keeps, for each rule and group, the events that matched, in order
of time. `Episodes` is the book of alerts of one rule. `GroupCache` is the streaming state of one
rule: for each live group all that it may still need. If a cap takes something away, the group is
dirty and backfill reads the store; a group that is not live is read from the store again when its
next event comes. Nothing here decides whether a rule is met.
"""

from __future__ import annotations

import heapq
import itertools
from bisect import bisect_left, bisect_right, insort
from collections import Counter, defaultdict
from collections.abc import Mapping
from dataclasses import dataclass, replace
from typing import TYPE_CHECKING, NamedTuple

if TYPE_CHECKING:
    from engine.load import Rule

FUTURE_LIMIT = 60_000  # ms that the time of an event may lie after its logged time

Group = tuple[str, ...]


@dataclass(frozen=True)
class Event:
    """Times are milliseconds (SPEC 9.1)."""

    uid: str
    log_name: str
    time: int
    logged_time: int
    fields: Mapping[str, object]


@dataclass(frozen=True)
class FiringPoint:
    rule_id: str
    group: Group
    time: int


class Item(NamedTuple):
    """One event in one group of one rule. Sorts by time."""

    time: int
    uid: str
    step: int
    note: str | Group = ""  # the value that a distinct rule counts; the group an absence reports


@dataclass(frozen=True)
class Change:
    kind: str  # OPEN, UPDATE, MERGE, CLOSED, RETRACT
    rule_id: str
    alert_id: str
    group: Group
    first_time: int
    last_time: int
    late: bool = False
    merged: str | None = None  # MERGE: the younger alert, which is now a part of `alert_id`


@dataclass
class Caps:
    """SPEC 10.7. `used` counts the cached events of all rules that share this object."""

    items: int = 256
    groups: int = 2_000
    total: int = 500_000
    per_origin: int = 200
    used: int = 0


class Store:
    def __init__(self) -> None:
        self._events: dict[str, Event] = {}
        self._refused: set[str] = set()
        self._items: dict[tuple[str, Group], list[Item]] = defaultdict(list)

    def take(self, event: Event) -> str:
        """`new`, or why the event is not: `future`, `duplicate` or `conflict`."""
        known = self._events.get(event.uid)
        if known is not None:
            same = _content(known) == _content(event)
            return "duplicate" if same else "conflict"
        if event.uid in self._refused:
            return "duplicate"
        if event.time > event.logged_time + FUTURE_LIMIT:
            self._refused.add(event.uid)
            return "future"
        self._events[event.uid] = event
        return "new"

    def event(self, uid: str) -> Event:
        return self._events[uid]

    def index(self, rule_id: str, group: Group, item: Item) -> None:
        insort(self._items[rule_id, group], item)

    def items(self, rule_id: str, group: Group) -> list[Item]:
        return self._items.get((rule_id, group), [])


def _content(event: Event) -> Event:
    """Without the logged time: the same event may be delivered at another time."""
    fields = {k: v for k, v in event.fields.items() if k != "logged_time"}
    return replace(event, logged_time=0, fields=fields)


@dataclass(eq=False)
class Episode:
    number: int
    first: int
    last: int
    closed: bool = False  # or a part of another one, or left without firing points


class Episodes:
    """Firing points of one group that lie at most `gap` apart, and the alerts that stand for them.

    The final episodes are a function of the set of points. Only the numbers depend on the order in
    which the points came.
    """

    def __init__(self, rule_id: str, gap: int) -> None:
        self._rule_id, self._gap = rule_id, gap
        self._opened = 0
        self._tie = itertools.count()
        self._points: dict[Group, set[int]] = defaultdict(set)
        self._episodes: dict[Group, list[Episode]] = defaultdict(list)  # in order of time
        self._due: list[tuple[int, int, Group, Episode]] = []
        self._watermark: float = float("-inf")

    def has(self, group: Group, time: int) -> bool:
        return time in self._points.get(group, ())

    def points(self, group: Group) -> list[int]:
        return sorted(self._points.get(group, ()))

    def all_points(self) -> set[FiringPoint]:
        rule_id = self._rule_id
        return {FiringPoint(rule_id, g, t) for g, times in self._points.items() for t in times}

    def final(self) -> list[tuple[Group, int, int]]:
        return sorted((g, e.first, e.last) for g, found in self._episodes.items() for e in found)

    def add(self, group: Group, time: int, late: bool) -> list[Change]:
        """A new firing point: it opens an episode, or it extends one, or it joins two."""
        self._points[group].add(time)
        episodes = self._episodes[group]
        at = bisect_right(episodes, time, key=lambda e: e.first)
        near = [
            e
            for e in episodes[max(at - 1, 0) : at + 1]
            if e.first - self._gap <= time <= e.last + self._gap
        ]
        if not near:
            return [self._open(group, time, time, at, late)]
        keep = min(near, key=lambda e: e.number)
        keep.first = min(time, *(e.first for e in near))
        keep.last = max(time, *(e.last for e in near))
        keep.closed = all(e.closed for e in near) and keep.last + self._gap < self._watermark
        self._wait(group, keep)
        for other in near:
            if other is not keep:
                other.closed = True
                episodes.remove(other)
                return [self._change("MERGE", group, keep, late, self._id(other))]
        return [self._change("UPDATE", group, keep, late)]

    def retract(self, group: Group, time: int) -> list[Change]:
        """A firing point that should not exist. Its episode shrinks, splits or goes."""
        self._points[group].discard(time)
        episodes = self._episodes[group]
        at = bisect_right(episodes, time, key=lambda e: e.first) - 1
        episode = episodes[at]
        runs: list[list[int]] = []
        for point in self.points(group):
            if episode.first <= point <= episode.last:
                if runs and point - runs[-1][1] <= self._gap:
                    runs[-1][1] = point
                else:
                    runs.append([point, point])
        if not runs:
            episode.closed = True
            episodes.remove(episode)
            return [self._change("RETRACT", group, episode, late=True)]
        episode.first, episode.last = runs[0]
        self._wait(group, episode)
        changes = [self._change("RETRACT", group, episode, late=True)]
        for step, (first, last) in enumerate(runs[1:], start=1):
            changes.append(self._open(group, first, last, at + step, late=True))
        return changes

    def close(self, watermark: float) -> list[Change]:
        """The episodes whose end is so old that no event can extend them in time."""
        self._watermark = max(watermark, self._watermark)
        changes = []
        while self._due and self._due[0][0] < self._watermark:
            _, _, group, episode = heapq.heappop(self._due)
            if not episode.closed and episode.last + self._gap < self._watermark:
                episode.closed = True
                changes.append(self._change("CLOSED", group, episode))
        return changes

    def _open(self, group: Group, first: int, last: int, at: int, late: bool) -> Change:
        self._opened += 1
        episode = Episode(self._opened, first, last)
        self._episodes[group].insert(at, episode)
        self._wait(group, episode)
        return self._change("OPEN", group, episode, late)

    def _wait(self, group: Group, episode: Episode) -> None:
        if not episode.closed:
            due = (episode.last + self._gap, next(self._tie), group, episode)
            heapq.heappush(self._due, due)

    def _id(self, episode: Episode) -> str:
        return f"{self._rule_id}-{episode.number:06d}"

    def _change(
        self,
        kind: str,
        group: Group,
        episode: Episode,
        late: bool = False,
        merged: str | None = None,
    ) -> Change:
        span = episode.first, episode.last
        return Change(kind, self._rule_id, self._id(episode), group, *span, late, merged)


class GroupCache:
    """The events that a rule holds in memory, for as long as it can still need them."""

    partial = True  # a group at its cap keeps its newest events; else it keeps none

    def __init__(self, rule: Rule, store: Store, caps: Caps | None = None) -> None:
        self.rule, self.store, self.caps = rule, store, caps or Caps()
        self.episodes = Episodes(rule.id, rule.timespan)
        self.watermark = float("-inf")
        self.nokey = 0
        self.capped: set[str] = set()  # the records to raise, taken by whoever raises them
        self._dirty: set[Group] = set()
        self._live: dict[Group, list[Item]] = {}
        self._origins: dict[Group, list[str]] = {}
        self._load: Counter[str] = Counter()  # live groups by origin
        self._expire: list[tuple[int, Group]] = []

    def dirty(self) -> set[Group]:
        return set(self._dirty)

    def _hold(self, event: Event, group: Group, item: Item) -> list[Item]:
        """Store an event, and cache it with what else its group needs. What is new in the cache."""
        self.store.index(self.rule.id, group, item)
        if event.time < self.watermark:
            self._dirty.add(group)
        if self.rule.kind == "single":
            return []  # it looks at one event and needs no other
        new = [item]
        if group in self._live:
            insort(self._live[group], item)
        else:
            stored = self.store.items(self.rule.id, group)
            since = self.watermark - self.rule.timespan
            new = stored[bisect_left(stored, since, key=lambda i: i.time) :]
            values = ((k, event.fields.get(k)) for k in ("src_ip", "actor_uid"))
            origins = [f"{k} {v}" for k, v in values if v]
            flooded = any(self._load[o] >= self.caps.per_origin for o in origins)
            if flooded or len(self._live) >= self.caps.groups:
                self._dirty.add(group)
                self.capped |= {"state_flood", "detector_degraded"}
                return []
            if not new:
                return []
            self._live[group], self._origins[group] = list(new), origins
            self._load.update(origins)
        self.caps.used += len(new)
        for i in new:
            heapq.heappush(self._expire, (i.time + self.rule.timespan, group))
        held = self._live[group]
        full, excess = self.caps.used > self.caps.total, len(held) - self.caps.items
        if full or excess > 0:
            self._dirty.add(group)
            self.capped.add("detector_degraded")
            self._drop(group, excess if self.partial and not full else len(held))
        return new

    def _drop(self, group: Group, oldest: int) -> None:
        held = self._live[group]
        del held[:oldest]
        self.caps.used -= oldest
        if not held:
            del self._live[group]
            self._load -= Counter(self._origins.pop(group))

    def advance(self, watermark: float) -> list[Change]:
        """The watermark moves: what can be decided now, and the episodes that end."""
        return self.settle(watermark) + self.episodes.close(self.watermark)

    def settle(self, watermark: float) -> list[Change]:
        """Forget what no event in time can need any more."""
        self.watermark = max(watermark, self.watermark)
        while self._expire and self._expire[0][0] < self.watermark:
            _, group = heapq.heappop(self._expire)
            if group in self._live:
                since = self.watermark - self.rule.timespan
                old = bisect_left(self._live[group], since, key=lambda i: i.time)
                self._drop(group, old)
        return []
