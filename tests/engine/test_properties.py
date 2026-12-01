"""T4.02 to T4.09: the engine against the oracle on random rules and streams (SPEC 10.6).

Profiles: `dev` 200 cases for each test, `ci` 1,000, `nightly` 5,000.
"""

from __future__ import annotations

from dataclasses import replace

from hypothesis import event, example, given
from hypothesis import strategies as st

from engine import oracle
from tests.engine.cases import (
    BEFORE,
    COUNT2,
    UNRELATED,
    Arrival,
    S,
    events,
    hits,
    marks,
)
from tests.engine.strategies import (
    ABSENCE,
    MONOTONE,
    Draw,
    cases_in_any_order,
    cases_in_time,
    draws,
    streams,
)
from tests.support import needs

needs("engine/run.py", "engine/load.py", "engine/window.py", "engine/absence.py")

from engine.store import Caps  # noqa: E402
from tests.engine.driver import (  # noqa: E402
    Run,
    book,
    oracle_episodes,
    oracle_points,
)

ALL = (*MONOTONE, *ABSENCE)
Case = tuple[Draw, int, list[Arrival]]


def shape(kind: str, window: int, threshold: int = 2, steps: int = 2) -> Draw:
    return Draw(kind, window, threshold, steps, False, False, "api")


def finished(text: str, lateness: int, stream: list[oracle.Event]) -> Run:
    done = Run(text, lateness).feed(stream)
    done.finish()
    return done


@given(cases_in_time(*ALL))
def test_t4_02_ep1_engine_equals_oracle_when_nothing_is_late(case: Case) -> None:
    rule, lateness, arrivals = case
    stream = events(arrivals)
    done = Run(rule.text, lateness).feed(stream)
    assert done.dirty() == set(), "nothing is late, so nothing needs backfill"
    done.finish()
    assert not any(c.late for c in done.changes)
    assert done.points() == oracle_points(rule.text, stream)
    assert done.episodes() == oracle_episodes(rule.text, stream)
    event(f"{rule.kind}: {'fires' if done.points() else 'quiet'}")


@given(cases_in_time(*ALL), st.data())
def test_t4_03_ep2_duplicates_change_nothing(case: Case, data: st.DataObject) -> None:
    rule, lateness, arrivals = case
    stream = events(arrivals)
    doubled = list(stream)
    for e in stream:
        if data.draw(st.booleans()):
            first = next(i for i, x in enumerate(doubled) if x is e)
            at = data.draw(st.integers(first + 1, len(doubled)))
            doubled.insert(at, replace(e, logged_time=e.logged_time + 1))
    plain, twice = (finished(rule.text, lateness, s) for s in (stream, doubled))
    assert twice.points() == plain.points()
    assert twice.episodes() == plain.episodes()
    assert list(twice.changes) == list(plain.changes)
    assert twice.engine.counts["duplicate"] == len(doubled) - len(stream)
    assert twice.engine.counts["conflict"] == 0


@given(cases_in_time(*MONOTONE))
@example((shape("event_count", 60), 200, hits(0, 10, 140, 150, 70, 80)))
def test_t4_04_ep4_opens_on_the_completing_arrival(case: Case) -> None:
    """After each arrival the engine knows exactly the points of what has arrived."""
    rule, lateness, arrivals = case
    stream = events(arrivals)
    done = Run(rule.text, lateness)
    known = done.points()
    for n, e in enumerate(stream, start=1):
        changes = done.push(e)
        now = done.points()
        assert now == oracle_points(rule.text, stream[:n])
        said = {c.group for c in changes if c.kind in ("OPEN", "UPDATE", "MERGE")}
        assert said == {g for g, _ in now - known}
        known = now


@given(cases_in_time(*MONOTONE))
def test_changes_alone_give_the_final_episodes(case: Case) -> None:
    rule, lateness, arrivals = case
    done = finished(rule.text, lateness, events(arrivals))
    alerts = book(done.changes)
    assert sorted((c.group, c.first_time, c.last_time) for c in alerts.values()) == done.episodes()
    assert all(c.kind == "CLOSED" for c in alerts.values())
    opened = [c.alert_id for c in done.changes if c.kind == "OPEN"]
    assert opened == [f"R99-{n:06d}" for n in range(1, len(opened) + 1)]


@given(cases_in_time(*ALL), st.integers(-(10**6), 10**7))
def test_t4_05_ep7_shift(case: Case, shift: int) -> None:
    rule, lateness, arrivals = case
    here = finished(rule.text, lateness, events(arrivals))
    there = finished(rule.text, lateness, events(arrivals, shift))
    moved = shift * S
    assert there.points() == {(g, t + moved) for g, t in here.points()}
    assert there.episodes() == [(g, a + moved, b + moved) for g, a, b in here.episodes()]
    assert [
        replace(c, first_time=c.first_time + moved, last_time=c.last_time + moved)
        for c in here.changes
    ] == there.changes


@given(cases_in_time(*(k for k in ALL if k != "single")))
def test_t4_06_ep8_split_by_group(case: Case) -> None:
    rule, lateness, arrivals = case
    rule = replace(rule, alias=False, report=False)
    whole = finished(rule.text, lateness, events(arrivals))
    parts = []
    for group in sorted({a.group for a in arrivals}):
        mine = [a for a in arrivals if a.group == group]
        parts += finished(rule.text, lateness, events(mine)).episodes()
    assert sorted(parts) == whole.episodes()


@given(cases_in_any_order(*MONOTONE))
def test_t4_07_ep6_adding_an_event_never_removes_a_point(case: Case) -> None:
    rule, lateness, arrivals = case
    stream = events(arrivals)
    done = Run(rule.text, lateness)
    known = done.points()
    for n, e in enumerate(stream, start=1):
        done.push(e)
        assert known <= done.points() <= oracle_points(rule.text, stream[:n])
        known = done.points()
    done.finish()
    assert known <= done.points()
    assert not any(c.kind == "RETRACT" for c in done.changes)
    for n in range(len(stream)):
        fewer = oracle_points(rule.text, stream[:n] + stream[n + 1 :])
        assert fewer <= oracle_points(rule.text, stream)


class Watermark:
    """SPEC 10.5, for sources that are all live."""

    def __init__(self, lateness: int) -> None:
        self.lateness, self.last, self.value = lateness * S, dict[str, int](), -(10**18)

    def see(self, e: oracle.Event) -> int:
        self.last[e.log_name] = max(e.time, self.last.get(e.log_name, e.time))
        self.value = max(self.value, min(self.last.values()) - self.lateness)
        return self.value


@given(cases_in_time(*ABSENCE))
@example((shape("absent_before", 10), 5, marks((500, "e"), (505, "u"), (506, "u"))))
@example((shape("absent_after", 60), 5, marks((0, "e"), (61, "a"), (65, "u"), (66, "u"))))
def test_t4_08_ep5_absence_decides_at_the_strict_watermark(case: Case) -> None:
    """Not before: a preventing event could still come. Not after: nothing is left to wait for."""
    rule, lateness, arrivals = case
    rule = replace(rule, report=False)
    stream = events(arrivals)
    wait = rule.window * S if rule.kind == "absent_after" else 0
    done, mark = Run(rule.text, lateness), Watermark(lateness)
    for n, e in enumerate(stream, start=1):
        done.push(e)
        reads = rule.service is None or e.log_name == rule.service
        now = mark.see(e) if reads else mark.value
        assert done.engine.watermark("R99") == now
        expected = {p for p in oracle_points(rule.text, stream[:n]) if p[1] + wait < now}
        assert done.points() == expected
    done.finish()
    assert done.points() == oracle_points(rule.text, stream)
    assert not any(c.kind == "RETRACT" for c in done.changes)


caps_ = st.builds(
    Caps,
    items=st.integers(2, 6),
    groups=st.integers(1, 3),
    total=st.sampled_from([3, 5, 10, 500_000]),
    per_origin=st.sampled_from([1, 2, 3, 200]),
)


@given(cases_in_any_order(*ALL), caps_, st.lists(st.integers(0, 14), max_size=4), st.booleans())
def test_t4_09_ep3_any_order_any_caps(
    case: Case, caps: Caps, ticks: list[int], backfill: bool
) -> None:
    rule, lateness, arrivals = case
    stream = events(arrivals)
    done = Run(rule.text, lateness, caps)
    clock = 0
    for n, e in enumerate(stream, start=1):
        done.push(e)
        clock = max(clock, e.logged_time)
        if n in ticks:
            clock += 17 * S
            done.tick(clock)
        if backfill and n in ticks:
            done.engine.backfill()
        if rule.kind in MONOTONE:
            assert done.points() <= oracle_points(rule.text, stream[:n])
    done.finish()
    assert done.points() == oracle_points(rule.text, stream)
    assert done.episodes() == oracle_episodes(rule.text, stream)
    assert done.dirty() == set()
    event(f"late changes: {any(c.late for c in done.changes)}")


@given(cases_in_any_order(*ALL))
def test_ep3_without_caps_on_whole_rules(case: Case) -> None:
    rule, lateness, arrivals = case
    stream = events(arrivals)
    done = finished(rule.text, lateness, stream)
    assert done.points() == oracle_points(rule.text, stream)
    assert done.episodes() == oracle_episodes(rule.text, stream)
    if rule.kind in MONOTONE:
        alerts = book(done.changes).values()
        assert sorted((c.group, c.first_time, c.last_time) for c in alerts) == done.episodes()


@given(draws("event_count", "value_count", "temporal_ordered"), st.data())
def test_t4_09_a_flood_of_one_off_groups(rule: Draw, data: st.DataObject) -> None:
    """Groups above the cap of one address fire nothing in the stream, and all of it afterwards."""
    rule = replace(rule, alias=False, service="api")
    stream = data.draw(streams(rule, groups="abcdef", longest=20, latest=8))
    stream = sorted((replace(a, more=a.more | {"src_ip": "192.0.2.1"}) for a in stream), key=_time)
    allowed = data.draw(st.integers(1, 3))
    flood = events(stream)
    done = Run(rule.text, 0, Caps(per_origin=allowed)).feed(flood)
    matching = [e for e in flood if e.fields["activity_name"] in rule.names]
    seen = list(
        dict.fromkeys(str(e.fields["actor_uid"]) for e in matching if e.fields["actor_uid"])
    )
    if max((e.time for e in flood), default=0) <= rule.window * S:
        # No group has left the window, so the first ones stay live and the others never enter.
        assert {g for (g,), _ in done.points()} <= set(seen[:allowed])
        assert {(g,) for g in seen[allowed:]} <= done.dirty()
        flooded = [r for r in done.records() if r["record"] == "state_flood"]
        assert len(flooded) == (1 if len(seen) > allowed else 0)
    done.finish()
    assert done.points() == oracle_points(rule.text, flood)


def _time(a: Arrival) -> int:
    return a.t


@given(cases_in_any_order("temporal_ordered"))
def test_ep9_no_event_serves_two_steps(case: Case) -> None:
    """A firing point of k steps rests on k different events."""
    rule, lateness, arrivals = case
    stream = events(arrivals)
    done = finished(rule.text, lateness, stream)
    for c in done.changes:
        evidence = done.engine.alert(c, 0, 0)["evidence_uids"]
        assert len(set(evidence)) == len(evidence)
        assert len(evidence) >= rule.steps


@given(cases_in_any_order(*ALL))
def test_the_order_of_arrival_decides_nothing_final(case: Case) -> None:
    rule, lateness, arrivals = case
    stream = events(arrivals)
    forward, backward = (finished(rule.text, lateness, s) for s in (stream, stream[::-1]))
    assert forward.episodes() == backward.episodes()


def test_a_point_beside_a_closed_episode_extends_it() -> None:
    """DX33 with the two ends: exactly W away joins, one more second opens a new alert."""
    for late, joined in ((70, True), (71, False)):
        arrivals = [Arrival(0), Arrival(10), Arrival(300, UNRELATED), Arrival(late)]
        done = finished(COUNT2, 0, events([*arrivals, Arrival(late, key=3)]))
        assert (len(done.episodes()) == 1) is joined


def test_value_that_is_missing_or_null_adds_nothing() -> None:
    from evalkit.streams import rule_text

    text = rule_text("value_count", 60, 2)
    for drop in ("missing", "null", "empty"):
        stream = events([Arrival(0, value="x"), Arrival(1, value="y")])
        fields = dict(stream[1].fields)
        fields.pop("client")
        if drop != "missing":
            fields["client"] = None if drop == "null" else ""
        stream[1] = replace(stream[1], fields=fields)
        done = finished(text, 0, stream)
        assert done.points() == oracle_points(text, stream) == set(), drop


def test_absence_event_without_a_key_is_no_point() -> None:
    done = finished(BEFORE, 0, events([Arrival(0, group=""), Arrival(100, UNRELATED)]))
    assert done.points() == set()
    assert done.engine.nokey() == {"R99": 1}
