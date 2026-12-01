"""Rules about what did not come: absence and silence (SPEC 10.4, 10.5). Pure.

An absence is not monotone: an event that prevents it may still come. So it is decided when the
watermark has passed the end of its window, strictly, because an event at the watermark is not late.
A group at its cap is left to backfill as a whole: to forget a preventing event would be to invent
an absence.
"""

from __future__ import annotations

import heapq
from bisect import bisect_left
from typing import TYPE_CHECKING

from engine.store import Caps, Change, Episodes, Event, Group, GroupCache, Item, Store
from engine.window import group_of

if TYPE_CHECKING:
    from engine.load import Rule

EVENT, ABSENT = 0, 1


class AbsenceRule(GroupCache):
    partial = False

    def __init__(self, rule: Rule, store: Store, caps: Caps | None = None) -> None:
        super().__init__(rule, store, caps)
        self._pending: list[tuple[int, Group, Item]] = []
        # Events that make a firing point true. With report-by, several groups share a point.
        self.support: dict[tuple[Group, int], set[str]] = {}

    def push(self, event: Event, is_absent_side: bool) -> list[Change]:
        """Nothing is decided on arrival."""
        group = group_of(event, self.rule.group_by[is_absent_side])
        report = group
        if self.rule.report_by and not is_absent_side:
            report = group_of(event, self.rule.report_by)
        if group is None or report is None:
            self.nokey += 1
            return []
        side = ABSENT if is_absent_side else EVENT
        for item in self._hold(event, group, Item(event.time, event.uid, side, report)):
            if item.step == EVENT and self._due(item) >= self.watermark:
                heapq.heappush(self._pending, (self._due(item), group, item))
        return []

    def settle(self, watermark: float) -> list[Change]:
        """Decide what no event in time can change any more; then forget."""
        self.watermark = max(watermark, self.watermark)
        changes = []
        while self._pending and self._pending[0][0] < self.watermark:
            _, group, item = heapq.heappop(self._pending)
            held = self._live.get(group)
            if held is not None and not self._prevented(held, item.time):
                changes += self._mark(item, True, late=False)
        return changes + super().settle(watermark)

    def recompute(self, group: Group) -> list[Change]:
        """Backfill. What cannot be decided yet stays with the stream, or else the group dirty."""
        self._dirty.discard(group)
        items = self.store.items(self.rule.id, group)
        events = [i for i in items if i.step == EVENT]
        decided = [i for i in events if self._due(i) < self.watermark]
        if len(decided) < len(events) and group not in self._live:
            self._dirty.add(group)
        answers = [(i, not self._prevented(items, i.time)) for i in decided]
        answers.sort(key=lambda answer: answer[1])  # first what is taken away
        return [c for i, fires in answers for c in self._mark(i, fires, late=True)]

    def _due(self, item: Item) -> int:
        after = self.rule.kind == "absence_after"
        return item.time + self.rule.timespan if after else item.time

    def _prevented(self, items: list[Item], time: int) -> bool:
        start = time if self.rule.kind == "absence_after" else time - self.rule.timespan
        low = bisect_left(items, start, key=lambda i: i.time)
        high = bisect_left(items, start + self.rule.timespan + 1, key=lambda i: i.time)
        return any(i.step == ABSENT for i in items[low:high])

    def _mark(self, item: Item, fires: bool, late: bool) -> list[Change]:
        assert isinstance(item.note, tuple)
        events = self.support.setdefault((item.note, item.time), set())
        before = bool(events)
        (events.add if fires else events.discard)(item.uid)
        if bool(events) == before:
            return []
        if fires:
            return self.episodes.add(item.note, item.time, late)
        return self.episodes.retract(item.note, item.time)


class Silence:
    """The only rule in processing time. A tick is the clock; what was heard is a logged time."""

    def __init__(self, rule: Rule) -> None:
        self.rule, self.episodes = rule, Episodes(rule.id, rule.timespan)
        self.last_heard: dict[str, int] = {}
        self._silent: set[str] = set()

    def heard(self, source: str, logged_time: int) -> None:
        if source in self.rule.sources and logged_time > self.last_heard.get(source, -1):
            self.last_heard[source] = logged_time
            self._silent.discard(source)

    def tick(self, now: int) -> list[Change]:
        changes = []
        for source in self.rule.sources:
            since = now - self.last_heard.setdefault(source, now)
            if since > self.rule.timespan and source not in self._silent:
                self._silent.add(source)
                changes += self.episodes.add((source,), now, late=False)
        return changes + self.episodes.close(now)
