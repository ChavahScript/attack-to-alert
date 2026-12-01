"""Rules over a window that is closed at both ends (SPEC 10.4, 10.5): single, count, distinct,
ordered. Pure: the store and the clockless watermark come from outside.

When one event is inserted at time t, which firing points can appear, and why no others? A firing
point p depends on the events of its group in [p - W, p] only. So t <= p <= t + W, and p is the time
of an event that matches the (last) step. Points outside that range see the same window as before.

What may be forgotten when the watermark moves to m? An event in time has t >= m, so every point it
can make has a window that starts at m - W or later: what is older than m - W is not needed. Not yet
what lies in [m - W, m]: a point that is still to come may count it. Nor the episodes: backfill of
the store can extend a closed one.

Why can two episodes join but never split? Adding an event never removes a point of these rules, and
a further point can only close a gap. An absence can lose a point, and then its episode may split.

An event that is late is kept and marks its group dirty; it is evaluated by backfill only.
"""

from __future__ import annotations

from bisect import bisect_left, bisect_right
from collections.abc import Iterable, Mapping
from typing import TYPE_CHECKING

from engine.match import MISSING, lookup
from engine.store import Change, Event, Group, GroupCache, Item

if TYPE_CHECKING:
    from engine.load import Rule


def watermark(
    last: Mapping[str, int], lateness: Mapping[str, int], live: Iterable[str], old: float
) -> float:
    """The slowest live source decides; without a live source nothing changes. A rule takes a new
    watermark only if it is larger than its own (`GroupCache.settle`)."""
    return min((last[s] - lateness[s] for s in live), default=old)


def group_of(event: Event, names: tuple[str, ...]) -> Group | None:
    """The values as text; None (no group) if one is missing, null, a list or the empty text.
    Without names, as for a single rule, the group is the source and the actor, if there is one."""
    if not names:
        actor = lookup(event.fields, "actor_uid")
        return (event.log_name, str(actor) if isinstance(actor, str | int) else "")
    found = [lookup(event.fields, name) for name in names]
    good = all(isinstance(v, str | int) and v != "" for v in found)
    return tuple(str(v) for v in found) if good else None


def because(rule: Rule, items: list[Item], time: int) -> list[Item]:
    """The events that make (group, time) a firing point; none if it is not one. An event of the
    (last) step has that time."""
    low = bisect_left(items, time - rule.timespan, key=lambda i: i.time)
    high = bisect_right(items, time, key=lambda i: i.time)
    if rule.kind == "event_count":
        return items[low:high] if high - low >= rule.threshold else []
    window = items[low:high]
    if rule.kind == "value_count":
        enough = len({i.note for i in window if i.note}) >= rule.threshold
        return window if enough else []
    chain: list[Item] = []  # single and ordered: the earliest event for each step but the last
    for step in range(rule.last_step):
        after = chain[-1].time if chain else time - rule.timespan
        found = next((i for i in window if i.step == step and i.time >= after), None)
        if found is None:
            return []
        chain.append(found)
    return chain + [i for i in window if i.step == rule.last_step and i.time == time]


class WindowRule(GroupCache):
    def push(self, event: Event, step: int) -> list[Change]:
        """An event that matches this step. If it is late, backfill decides."""
        rule = self.rule
        group = group_of(event, rule.group_by[step])
        if group is None:
            self.nokey += 1
            return []
        note = lookup(event.fields, rule.field) if rule.kind == "value_count" else None
        text = "" if note is None or note is MISSING or note == [] else str(note)
        place = step if rule.kind == "temporal_ordered" else 0
        item = Item(event.time, event.uid, place, text)
        self._hold(event, group, item)
        if event.time < self.watermark:
            return []
        if rule.kind == "single":
            return self._decide(group, [item], [item], late=False)
        items = self._live.get(group, [])
        low = bisect_left(items, event.time, key=lambda i: i.time)
        high = bisect_right(items, event.time + rule.timespan, key=lambda i: i.time)
        return self._decide(group, items, items[low:high], late=False)

    def recompute(self, group: Group) -> list[Change]:
        """Backfill: the meaning of the rule over all events of the group."""
        self._dirty.discard(group)
        items = self.store.items(self.rule.id, group)
        return self._decide(group, items, items, late=True)

    def _decide(
        self, group: Group, items: list[Item], near: list[Item], late: bool
    ) -> list[Change]:
        changes = []
        for time in sorted({i.time for i in near if i.step == self.rule.last_step}):
            if not self.episodes.has(group, time) and because(self.rule, items, time):
                changes += self.episodes.add(group, time, late)
        return changes
