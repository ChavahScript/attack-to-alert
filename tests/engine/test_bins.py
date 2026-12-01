"""T4.23: minimal bursts against fixed bins, a check on baseline BL1."""

from __future__ import annotations

import random

import pytest
from hypothesis import given
from hypothesis import strategies as st

from engine.oracle import Event, Rule, firing_points
from evalkit.bins import bin_points

W, N = 60_000, 5
RULE = Rule("R01", "event_count", (lambda e: True,), (("g",),), W, N)


def burst(start: int, length: int) -> list[Event]:
    times = [start + length * i // (N - 1) for i in range(N)]
    return [Event(str(i), "api", t, t, {"g": "x"}) for i, t in enumerate(times)]


@pytest.mark.parametrize("length", [0, 6_000, 20_000, 30_000, 45_000, 59_999])
def test_t4_23_miss_rate_is_burst_length_over_bin_length(length: int) -> None:
    draw = random.Random(423)
    tries = 4_000
    missed = 0
    for _ in range(tries):
        events = burst(1_806_278_400_000 + draw.randrange(W), length)
        assert len(firing_points(RULE, events)) == 1
        missed += not bin_points(RULE, events)
    assert abs(missed / tries - length / W) < 0.03


def test_every_phase_once() -> None:
    """Exactly: over all W phases of a burst of length b, b of them straddle a border."""
    rule = Rule("R", "event_count", (lambda e: True,), (("g",),), 60, 5)
    missed = 0
    for phase in range(60):
        times = [600 + phase + t for t in (0, 5, 10, 15, 20)]
        events = [Event(str(i), "api", t, t, {"g": "x"}) for i, t in enumerate(times)]
        missed += not bin_points(rule, events)
    assert missed == 20


def test_dx03_is_missed() -> None:
    times = [270, 280, 290, 310, 320]
    events = [Event(str(i), "api", t * 1000, t * 1000, {"g": "x"}) for i, t in enumerate(times)]
    assert len(firing_points(RULE, events)) == 1
    assert bin_points(RULE, events) == set()


@given(st.lists(st.integers(0, 400), max_size=15), st.integers(1, 4), st.integers(1, 100))
def test_bins_find_nothing_that_is_not_there(times: list[int], n: int, window: int) -> None:
    rule = Rule("R", "event_count", (lambda e: True,), (("g",),), window, n)
    events = [Event(str(i), "api", t, t, {"g": "x"}) for i, t in enumerate(times)]
    assert bin_points(rule, events) <= firing_points(rule, events)


def test_other_kinds_have_no_bins() -> None:
    with pytest.raises(ValueError):
        bin_points(Rule("R", "absent_before", (), ()), [])
