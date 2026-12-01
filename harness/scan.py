"""Reading back what a lab recorded. Pure."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from itertools import pairwise
from typing import Any

MOST = 5_000


def tick_gaps(lines: Sequence[Mapping[str, Any]], most: int = MOST) -> list[tuple[int, int]]:
    """Gaps of more than 5 s between ticks (ms): the machine slept, or the engine stopped.

    Fewer than two ticks is a gap too: a day nobody watched is no day without alerts.
    """
    times = [int(line["now"]) for line in lines]
    if len(times) < 2:
        return [(0, 0)]
    return [(a, b) for a, b in pairwise(times) if b - a > most]
