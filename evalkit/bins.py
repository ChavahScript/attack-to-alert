"""Baseline BL1: the same rules over fixed time bins instead of sliding windows (DETECTION 5).

A bin of the rule's timespan W starts at every multiple of W since the epoch and holds
[start, start + W). Inside a bin the meaning of SPEC 10.4 applies; nothing crosses its border. A
minimal burst of length b therefore goes unseen with probability b / W. The baseline is given the
whole set, so it is never worse because of lateness; what it misses is what the bins cost.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable

from engine.oracle import Event, FiringPoint, Rule, firing_points

BINNED = ("event_count", "value_count", "temporal_ordered")


def bin_points(rule: Rule, events: Iterable[Event]) -> set[FiringPoint]:
    """The firing points that can be seen inside one bin. Other kinds of rule have no bins."""
    if rule.kind not in BINNED:
        raise ValueError(f"no bins for a rule of kind {rule.kind}")
    bins: dict[int, list[Event]] = defaultdict(list)
    for e in events:
        bins[e.time // rule.timespan].append(e)
    return {p for inside in bins.values() for p in firing_points(rule, inside)}
