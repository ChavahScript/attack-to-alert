"""T4.01, the part that the meaning alone decides: the oracle against the rows of SPEC 10.10.

Also the two readings of SPEC 10.2 and 10.3 that the oracle's predicates rest on.
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

import pytest
import yaml
from hypothesis import given
from hypothesis import strategies as st

from engine.oracle import (
    Event,
    FiringPoint,
    Rule,
    admitted,
    episodes,
    firing_points,
    nokey,
    silence_points,
)
from tests.engine import reference
from tests.engine.cases import (
    COUNT,
    CX,
    CX_TRUTH,
    DX,
    ERROR,
    MX,
    MX_EVENT,
    SINGLE,
    Arrival,
    Case,
    S,
    events,
)


def rule_of(text: str) -> Rule:
    rule = reference.load_text(text, "R99").rule
    assert rule is not None
    return rule


def seconds(points: Iterable[FiringPoint]) -> list[int]:
    return sorted(p.time // S for p in points)


@pytest.mark.parametrize("case", DX, ids=lambda c: c.id)
def test_t4_01_worked_examples(case: Case) -> None:
    points = firing_points(rule_of(case.rule), events(case.arrivals))
    assert seconds(points) == case.points
    found = episodes(points, case.gap * S)
    assert [(a // S, b // S) for _, a, b in found] == case.episodes


@pytest.mark.parametrize("case", DX, ids=lambda c: c.id)
def test_order_of_arrival_is_not_part_of_the_meaning(case: Case) -> None:
    given_order = events(case.arrivals)
    rule = rule_of(case.rule)
    assert firing_points(rule, given_order[::-1]) == firing_points(rule, given_order)


def test_dx23_the_future_is_in_no_set() -> None:
    kept, dropped = events([Arrival(160, logged=100), Arrival(161, logged=100)])
    assert admitted([kept, dropped]) == [kept]


def test_dx24_an_event_without_a_key_is_counted() -> None:
    rule = rule_of(COUNT)
    assert nokey(rule, events([Arrival(0, group="")])) == 1
    assert nokey(rule, events([Arrival(0)])) == 0


def test_dx25_silence() -> None:
    assert silence_points("R10", ["api"], 60, [("api", 0)], [60]) == set()
    expected = {FiringPoint("R10", ("api",), 61)}
    assert silence_points("R10", ["api"], 60, [("api", 0)], [60, 61]) == expected


def test_dx32_silence_once_until_heard_again() -> None:
    heard = [("api", 0), ("api", 150)]
    expected = {FiringPoint("R10", ("api",), 61)}
    assert silence_points("R10", ["api"], 60, heard, range(201)) == expected
    again = {*expected, FiringPoint("R10", ("api",), 211)}
    assert silence_points("R10", ["api"], 60, heard, range(260)) == again


def test_a_source_never_heard_counts_as_heard_at_the_first_tick() -> None:
    found = silence_points("R10", ["api", "idp"], 60, [("api", 90)], range(40, 140))
    assert found == {FiringPoint("R10", ("idp",), 101)}


def test_the_first_copy_counts() -> None:
    first, second = events([Arrival(0, key=1), Arrival(50, key=1)])
    assert admitted([first, second]) == [first]
    assert admitted([second, first]) == [second]


def test_single_rules_group_by_source_and_actor() -> None:
    rule = rule_of(SINGLE)
    assert rule.kind == "single"
    points = firing_points(rule, events([Arrival(0, group=""), Arrival(0, group="u")]))
    assert {p.group for p in points} == {("api", ""), ("api", "u")}


def test_episodes_keep_groups_apart() -> None:
    points = [FiringPoint("R", (g,), t) for g, t in [("a", 0), ("b", 5), ("a", 10), ("a", 21)]]
    expected = [(("a",), 0, 10), (("a",), 21, 21), (("b",), 5, 5)]
    assert episodes(points, 10) == expected


@pytest.mark.parametrize("ident, text, expected", MX, ids=[m[0] for m in MX])
def test_reference_matcher(ident: str, text: str, expected: bool | str) -> None:
    obj = yaml.safe_load(text)
    if expected == ERROR:
        with pytest.raises(reference.NotAccepted):
            reference.selection(obj)
    else:
        assert reference.selection(obj)(MX_EVENT) is expected


@pytest.mark.parametrize("ident, text, expected", CX, ids=[c[0] for c in CX])
def test_reference_conditions(ident: str, text: str, expected: bool | str) -> None:
    if expected == ERROR:
        with pytest.raises(reference.NotAccepted):
            reference.condition(text, list(CX_TRUTH))
    else:
        assert reference.condition(text, list(CX_TRUTH))(CX_TRUTH) is expected


# ------------------------------------------- the definition against a still plainer formulation


def flat(t: int, n: int, side: int, group: int, value: int) -> Event:
    fields: dict[str, Any] = {"s": side, "g": f"g{group}", "v": f"v{value}" if value else ""}
    return Event(str(n), "api", t, t, fields)


streams = st.lists(
    st.tuples(st.integers(0, 12), st.integers(0, 2), st.integers(0, 1), st.integers(0, 2)),
    max_size=8,
).map(lambda rows: [flat(t, n, s, g, v) for n, (t, s, g, v) in enumerate(rows)])


def sides(n: int) -> tuple[Any, ...]:
    return tuple((lambda e, i=i: e.fields["s"] == i) for i in range(n))


@given(streams, st.integers(1, 6), st.integers(1, 4))
def test_count_is_a_count_over_pairs(stream: list[Event], window: int, n: int) -> None:
    rule = Rule("R", "event_count", sides(1), (("g",),), window, n)
    expected = set()
    for e in stream:
        if e.fields["s"] == 0:
            near = [
                x
                for x in stream
                if x.fields["s"] == 0
                and x.fields["g"] == e.fields["g"]
                and 0 <= e.time - x.time <= window
            ]
            if len(near) >= n:
                expected.add(FiringPoint("R", (str(e.fields["g"]),), e.time))
    assert firing_points(rule, stream) == expected


@given(streams, st.integers(1, 12))
def test_ordered_is_a_choice_of_one_event_per_step(stream: list[Event], window: int) -> None:
    rule = Rule("R", "temporal_ordered", sides(3), (("g",),) * 3, window)
    expected = set()
    for x in stream:
        for y in stream:
            for z in stream:
                if (
                    [e.fields["s"] for e in (x, y, z)] == [0, 1, 2]
                    and len({e.fields["g"] for e in (x, y, z)}) == 1
                    and x.time <= y.time <= z.time <= x.time + window
                ):
                    expected.add(FiringPoint("R", (str(z.fields["g"]),), z.time))
    assert firing_points(rule, stream) == expected


@given(streams, st.integers(1, 6))
def test_absence_looks_one_way(stream: list[Event], window: int) -> None:
    for mode, sign in (("before", 1), ("after", -1)):
        rule = Rule("R", f"absent_{mode}", sides(2), (("g",),) * 2, window)
        expected = {
            FiringPoint("R", (str(e.fields["g"]),), e.time)
            for e in stream
            if e.fields["s"] == 0
            and not any(
                x.fields["s"] == 1
                and x.fields["g"] == e.fields["g"]
                and 0 <= (e.time - x.time) * sign <= window
                for x in stream
            )
        }
        assert firing_points(rule, stream) == expected
