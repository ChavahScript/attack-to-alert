"""T4.01 through the engine, T4.10 to T4.12: the rows of SPEC 10.10 step by step."""

from __future__ import annotations

from collections.abc import Sequence
from itertools import pairwise

import pytest

from engine.oracle import Event
from tests.engine.cases import (
    BEFORE,
    COUNT,
    COUNT2,
    COUNTED,
    DX,
    ORDERED,
    SINGLE,
    UNRELATED,
    Arrival,
    Case,
    S,
    events,
    hits,
    marks,
    rule_text,
)
from tests.support import needs

needs("engine/run.py", "engine/load.py", "engine/window.py", "engine/absence.py")

from engine.run import Engine  # noqa: E402
from engine.store import Caps, Change  # noqa: E402
from tests.engine.driver import Run, oracle_episodes, oracle_points  # noqa: E402

ROWS = {c.id: c for c in DX}
Short = tuple[str, str, int, int, bool]


def short(changes: Sequence[Change]) -> list[Short]:
    return [(c.kind, c.alert_id, c.first_time // S, c.last_time // S, c.late) for c in changes]


def without_closed(changes: Sequence[Change]) -> list[Short]:
    return [c for c in short(changes) if c[0] != "CLOSED"]


def run(ident: str, caps: Caps | None = None) -> Run:
    case = ROWS[ident]
    return Run(case.rule, case.lateness, caps).feed(events(case.arrivals))


def opened(number: int, first: int, last: int, late: bool = False) -> Short:
    return ("OPEN", f"R99-{number:06d}", first, last, late)


@pytest.mark.parametrize("case", DX, ids=lambda c: c.id)
def test_t4_01_final_episodes(case: Case) -> None:
    done = Run(case.rule, case.lateness).feed(events(case.arrivals))
    done.finish()
    assert sorted(t // S for _, t in done.points()) == case.points
    assert [(a // S, b // S) for _, a, b in done.episodes()] == case.episodes
    assert done.points() == oracle_points(case.rule, events(case.arrivals))
    assert done.episodes() == oracle_episodes(case.rule, events(case.arrivals))


@pytest.mark.parametrize("case", DX, ids=lambda c: c.id)
def test_t4_01_far_from_the_epoch(case: Case) -> None:
    """The same rows at the time of SPEC 1.1."""
    offset = 1_806_278_400
    done = Run(case.rule, case.lateness).feed(events(case.arrivals, offset))
    done.finish()
    assert sorted(t // S - offset for _, t in done.points()) == case.points


@pytest.mark.parametrize(
    "ident, at, first",
    [
        ("DX01", 4, 60),
        ("DX03", 4, 320),
        ("DX04", 4, 10),
        ("DX05", 4, 60),
        ("DX08", 2, 600),
        ("DX10", 1, 100),
        ("DX12", 1, 100),
        ("DX13a", 1, 900),
        ("DX14", 1, 10),
        ("DX31", 1, 100),
    ],
)
def test_opens_on_the_arrival_that_completes_it(ident: str, at: int, first: int) -> None:
    done = run(ident)
    kinds = [without_closed(s) for s in done.steps]
    assert all(k == [] for k in kinds[:at])
    assert kinds[at] == [opened(1, first, first)]


def test_dx06_a_late_event_is_found_by_backfill() -> None:
    done = run("DX06")
    assert done.changes == []
    assert done.dirty() == {("u-t1-clerk",)}
    assert without_closed(done.finish()) == [opened(1, 60, 60, late=True)]
    assert done.dirty() == set()


def test_dx07_the_same_uid_again() -> None:
    done = run("DX07")
    assert done.engine.counts["duplicate"] == 1
    assert done.finish() == []


def test_dx14_two_alerts() -> None:
    done = run("DX14")
    done.finish()
    assert [c for c in without_closed(done.changes) if c[0] == "OPEN"] == [
        opened(1, 10, 10),
        opened(2, 200, 200),
    ]


def test_dx15_episodes_join_and_the_older_id_stays() -> None:
    done = run("DX15")
    found = [without_closed(s) for s in done.steps]
    assert found[1] == [opened(1, 10, 10)]
    assert found[3] == [opened(2, 150, 150)]
    assert found[4] == [("UPDATE", "R99-000001", 10, 70, False)]
    merge = [c for c in done.steps[5] if c.kind == "MERGE"]
    assert [(c.alert_id, c.merged) for c in merge] == [("R99-000001", "R99-000002")]
    assert short(done.steps[5])[-1][2:4] == (10, 150)


def test_dx17_decided_by_the_watermark() -> None:
    done = run("DX17")
    assert done.changes == []
    done.finish()
    assert done.changes == []


def test_dx18_strictly_greater() -> None:
    done = run("DX18")
    assert [without_closed(s) for s in done.steps] == [[], [], [opened(1, 500, 500)]]


def test_dx19_fires_at_the_end_of_the_stream() -> None:
    done = run("DX19b")
    assert done.changes == []
    assert without_closed(done.finish()) == [opened(1, 500, 500)]


def test_dx21_after() -> None:
    done = run("DX21")
    assert [without_closed(s) for s in done.steps] == [[], [], [], [opened(1, 0, 0)]]


def test_dx20_after_exactly_at_the_end_of_the_window() -> None:
    done = run("DX20")
    assert done.changes == []
    assert done.finish() == []


def test_dx22_t4_12_watermark_of_the_live_sources() -> None:
    """`respond` seen to 40, `api` to 100, lateness 5 s: 35, and 95 after 31 s of silence."""
    done = Run(rule_text("absent_after", 60, service=None), 5)
    early, late = events(
        [Arrival(40, UNRELATED, log="respond"), Arrival(100, UNRELATED, logged=70)]
    )
    done.push(early)
    done.push(late)
    done.tick(70 * S)
    assert done.engine.watermark("R99") == 35 * S
    done.tick(71 * S)
    assert done.engine.watermark("R99") == 95 * S


def test_t4_12_a_source_that_stops_and_comes_back() -> None:
    """The watermark never moves back, and an event older than it is late."""
    done = Run(rule_text("absent_after", 60, service=None), 5)
    done.feed(events([Arrival(40, UNRELATED, log="respond"), Arrival(100, UNRELATED, logged=100)]))
    done.tick(101 * S)
    assert done.engine.watermark("R99") == 95 * S
    done.feed(events([Arrival(41, log="respond", logged=102, key=7)]))
    done.tick(102 * S)
    assert done.engine.watermark("R99") == 95 * S
    assert done.dirty() == {("u-t1-clerk",)}


def test_t4_12_if_no_source_is_live_the_watermark_stays() -> None:
    done = Run(COUNT, 5)
    done.feed(events([Arrival(100)]))
    done.tick(100 * S)
    assert done.engine.watermark("R99") == 95 * S
    done.tick(500 * S)
    assert done.engine.watermark("R99") == 95 * S


def test_t4_12_a_heartbeat_counts_as_an_event() -> None:
    done = Run(BEFORE, 5)
    done.feed(events([Arrival(500), Arrival(506, "heartbeat")]))
    assert without_closed(done.changes) == [opened(1, 500, 500)]


def test_t4_12_a_source_the_rule_does_not_read_moves_nothing() -> None:
    done = Run(BEFORE, 5)
    done.feed(events([Arrival(500), Arrival(900, "heartbeat", log="idp")]))
    assert done.changes == []
    assert done.engine.watermark("R99") == 495 * S


def test_dx23_t4_11_the_future() -> None:
    done = Run(COUNT, 0)
    good, bad = events([Arrival(160, logged=100), Arrival(161, logged=100)])
    done.push(good)
    before = done.engine.watermark("R99")
    assert before == 160 * S
    done.push(bad)
    assert done.engine.watermark("R99") == before
    assert done.engine.counts["future"] == 1
    assert [r["record"] for r in done.records()] == ["quarantined"]


def test_t4_11_one_event_a_year_ahead_changes_nothing_else() -> None:
    year = 365 * 86_400
    plain = [0, 10, 20, 30, 60, 300, 310, 320, 330, 340]
    for at in range(len(plain) + 1):
        arrivals = hits(*plain)
        arrivals.insert(at, Arrival(year, logged=plain[min(at, len(plain) - 1)], key=1))
        done = Run(COUNT, 5).feed(events(arrivals))
        done.finish()
        assert sorted(t // S for _, t in done.points()) == [60, 340], at
        assert not any(c.late for c in done.changes)


def test_dx24_no_key() -> None:
    done = Run(COUNT).feed(events([Arrival(0, group="")]))
    assert done.engine.nokey() == {"R99": 1}
    assert done.finish() == []


def test_dx26_a_cap_is_made_good_by_backfill() -> None:
    done = run("DX26", Caps(items=3))
    assert done.changes == []
    assert done.dirty() == {("u-t1-clerk",)}
    assert [r["record"] for r in done.records()] == ["detector_degraded"]
    assert without_closed(done.finish()) == [opened(1, 40, 40, late=True)]


def test_one_degraded_record_in_600_seconds() -> None:
    done = Run(COUNT, 0, Caps(items=3)).feed(events(hits(*range(0, 1300, 10))))
    records = [r for r in done.records() if r["record"] == "detector_degraded"]
    assert 2 <= len(records) <= 3
    times = [r["logged_time"] for r in records]
    assert all(b - a >= 600 * S for a, b in pairwise(times))


def test_dx28_a_late_preventing_event_takes_a_firing_point_away() -> None:
    done = run("DX28")
    assert [without_closed(s) for s in done.steps] == [[], [opened(1, 500, 500)], []]
    assert done.dirty() == {("u-t1-clerk",)}
    assert [c[0] for c in without_closed(done.finish())] == ["RETRACT"]
    assert done.episodes() == []


def test_dx30_a_retraction_splits_an_episode() -> None:
    done = run("DX30")
    before = [c for s in done.steps for c in without_closed(s)]
    assert before[0] == opened(1, 0, 0)
    assert before[-1] == ("UPDATE", "R99-000001", 0, 16, False)
    after = without_closed(done.finish())
    assert ("RETRACT", "R99-000001", 0, 0, True) in after
    assert opened(2, 16, 16, late=True) in after
    assert len(after) == 2


def test_dx33_a_closed_alert_is_extended() -> None:
    done = run("DX33")
    assert short(done.steps[1]) == [opened(1, 10, 10)]
    assert short(done.steps[2]) == [("CLOSED", "R99-000001", 10, 10, False)]
    assert done.steps[3] == []
    assert without_closed(done.finish()) == [("UPDATE", "R99-000001", 10, 50, True)]


def test_closed_when_the_end_plus_the_window_has_passed() -> None:
    done = Run(COUNT2).feed(events([*hits(0, 10), Arrival(70, UNRELATED)]))
    assert [c.kind for c in done.changes] == ["OPEN"]
    done.feed(events([Arrival(71, UNRELATED, key=9)]))
    assert [c.kind for c in done.changes] == ["OPEN", "CLOSED"]


def test_open_episodes_are_closed_at_the_end() -> None:
    done = Run(COUNT2).feed(events(hits(0, 10)))
    assert [c.kind for c in done.finish()] == ["CLOSED"]


def test_a_conflicting_copy_is_said_once_and_the_first_counts() -> None:
    first = Arrival(0, key=1)
    other = Arrival(100, key=1)
    done = Run(COUNT2).feed(events([first, other, other, Arrival(90)]))
    done.finish()
    assert done.points() == set()
    assert [r["record"] for r in done.records()] == ["uid_conflict"]


def test_backfill_at_most_every_300_seconds() -> None:
    done = Run(COUNT2, 5).feed(events(hits(0, 100)))
    done.tick(100 * S)
    done.feed(events([Arrival(50, key=1, logged=101)]))
    assert done.dirty()
    for now in range(101, 400):
        assert done.tick(now * S) == []
    found = done.tick(400 * S)
    assert all(c.late for c in found if c.kind != "CLOSED")
    assert next(c[0] for c in without_closed(found)) == "OPEN"
    assert [(a // S, b // S) for _, a, b in done.episodes()] == [(50, 100)]
    assert done.points() == {(("u-t1-clerk",), 50 * S), (("u-t1-clerk",), 100 * S)}


# ------------------------------------------------------------------------------- T4.10: silence


def silence(limit: int = 60, sources: Sequence[str] = ("api",)) -> str:
    import yaml

    outer = yaml.safe_load(SINGLE)
    outer = {k: v for k, v in outer.items() if k not in ("logsource", "detection")}
    return yaml.safe_dump({**outer, "x-silence": {"sources": list(sources), "limit": limit}})


def heard(t: int, log: str = "api") -> Event:
    (event,) = events([Arrival(t, "heartbeat", log=log, key=t)])
    return event


def test_dx25_silence() -> None:
    done = Run(silence())
    done.push(heard(0))
    assert done.tick(60 * S) == []
    assert short(done.tick(61 * S)) == [opened(1, 61, 61)]


def test_dx32_once_until_heard_again() -> None:
    done = Run(silence())
    found: dict[int, list[Short]] = {}
    for now in range(201):
        if now in (0, 150):
            done.push(heard(now))
        found[now] = without_closed(done.tick(now * S))
    assert {t for t, c in found.items() if c} == {61}
    assert done.points() == {(("api",), 61 * S)}
    later = [now for now in range(201, 300) if without_closed(done.tick(now * S))]
    assert later == [211]


def test_t4_10_a_collector_that_stops_silences_all_four() -> None:
    four = ("api", "idp", "respond", "collector")
    done = Run(silence(sources=four))
    for now in range(200):
        if now <= 50 and now % 10 == 0:
            for source in four:
                done.push(heard(now, source))
        done.tick(now * S)
    assert done.points() == {((s,), 111 * S) for s in four}


def test_t4_10_a_replay_of_the_recorded_ticks_is_the_same() -> None:
    def play() -> list[Short]:
        done = Run(silence(sources=("api", "idp")))
        for now in (0, 1, 2, 30, 61, 62, 90, 91, 92, 93, 200):
            if now in (1, 90):
                done.push(heard(now))
            done.tick(now * S)
        done.finish()
        return short(done.changes)

    first = play()
    assert first == play()
    assert {c[0] for c in first} == {"OPEN", "CLOSED"}


def test_t4_10_a_source_that_was_never_heard() -> None:
    done = Run(silence())
    found = [now for now in range(40, 140) if without_closed(done.tick(now * S))]
    assert found == [101]


def test_silence_episodes_close_after_the_limit() -> None:
    done = Run(silence())
    for now in range(140):
        done.tick(now * S)
    assert [c.kind for c in done.changes][:1] == ["OPEN"]
    done.finish()
    assert [c.kind for c in done.changes] == ["OPEN", "CLOSED"]


# ---------------------------------------------------------------------------------------- 10.7


def test_a_flood_of_groups_from_one_address_is_not_evaluated_and_is_made_good() -> None:
    """SPEC 10.7: groups above the cap go to the store only and fire nothing in the stream."""
    text = rule_text("event_count", 60, 2, group_by=["session_uid"])
    caps = Caps(per_origin=3)
    arrivals = [
        Arrival(t, more={"session_uid": f"a{g:011x}", "src_ip": "192.0.2.1"})
        for t, g in enumerate([*range(10), *range(10)])
    ]
    done = Run(text, 0, caps).feed(events(arrivals))
    in_stream = {g for g, _ in done.points()}
    assert in_stream == {(f"a{g:011x}",) for g in range(3)}
    assert [r["record"] for r in done.records()].count("state_flood") == 1
    flooded = {(f"a{g:011x}",) for g in range(3, 10)}
    assert flooded <= done.dirty()
    done.finish()
    assert done.points() == oracle_points(text, events(arrivals))
    assert len(done.points()) == 10


def test_caps_of_the_specification() -> None:
    caps = Caps()
    assert (caps.items, caps.groups, caps.total, caps.per_origin) == (256, 2_000, 500_000, 200)


def test_the_engine_uses_the_lateness_of_the_specification() -> None:
    from engine.load import load_text

    engine = Engine([load_text(BEFORE, "R99")])
    from tests.engine.driver import engine_event

    for e in events([Arrival(500, COUNTED), Arrival(600, "heartbeat")]):
        engine.push(engine_event(e))
    assert engine.watermark("R99") == 595 * S


def test_after_mode_waits_for_the_watermark_of_every_live_source() -> None:
    """R11 reads `api` and `respond`: `api` alone does not decide while `respond` is live."""
    text = rule_text("absent_after", 60, service=None)
    done = Run(text, 5)
    done.feed(
        events(
            [
                Arrival(0, log="respond"),
                Arrival(1, "heartbeat", log="respond"),
                Arrival(100, "heartbeat"),
            ]
        )
    )
    assert done.changes == []
    done.feed(events([Arrival(66, "heartbeat", log="respond", key=5)]))
    assert without_closed(done.changes) == [opened(1, 0, 0)]


def test_ordered_steps_marked() -> None:
    done = Run(ORDERED).feed(events(marks((0, "1"), (10, "2"), (20, "2"))))
    done.finish()
    assert [t // S for _, t in sorted(done.points())] == [10, 20]
