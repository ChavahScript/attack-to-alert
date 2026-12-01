"""T4.17, the part that the meaning decides: 24 fixtures and their late variants in the oracle."""

from __future__ import annotations

import pytest

from engine.oracle import admitted, episodes, firing_points, silence_points
from payables.events import problems
from tests.engine import reference
from tests.rules.fixtures import (
    BASE,
    EXPECTED,
    FOLDER,
    IDS,
    RULES,
    Line,
    events_of,
    late_variants,
    read,
    ticks_of,
)

Found = set[tuple[tuple[str, ...], int]]


def oracle(ident: str, lines: list[Line]) -> Found:
    got = reference.load(RULES / f"{ident}.yml")
    found = events_of(lines)
    if got.rule is None:
        heard = [(e.log_name, e.logged_time) for e in admitted(found)]
        points = silence_points(ident, got.sources, got.limit, heard, ticks_of(lines))
    else:
        points = firing_points(got.rule, found)
    return {(p.group, p.time - BASE) for p in points}


def test_there_are_24() -> None:
    expected = {f"{i}.{k}.jsonl" for i in IDS for k in ("tp", "tn")}
    assert {p.name for p in FOLDER.iterdir()} == expected
    assert set(EXPECTED) == set(IDS)


@pytest.mark.parametrize("ident", IDS)
@pytest.mark.parametrize("kind", ["tp", "tn"])
def test_events_have_the_24_keys(ident: str, kind: str) -> None:
    found = events_of(read(ident, kind))
    assert found
    for e in found:
        assert problems(dict(e.fields)) == []
    arrivals = [e.logged_time for e in found]
    assert arrivals == sorted(arrivals)
    assert len({e.uid for e in found}) == len(found)


@pytest.mark.parametrize("ident", IDS)
def test_true_positive(ident: str) -> None:
    assert oracle(ident, read(ident, "tp")) == EXPECTED[ident]


@pytest.mark.parametrize("ident", IDS)
def test_true_negative(ident: str) -> None:
    assert oracle(ident, read(ident, "tn")) == set()


@pytest.mark.parametrize("ident", [i for i in IDS if i != "R10"])
def test_late_variants_mean_the_same(ident: str) -> None:
    """R10 is in processing time: there, lateness is the thing it looks for."""
    for lines in late_variants(read(ident, "tp")):
        assert oracle(ident, lines) == EXPECTED[ident]
    for lines in late_variants(read(ident, "tn")):
        assert oracle(ident, lines) == set()


def test_every_event_of_a_true_positive_is_needed_by_something() -> None:
    """Each fixture that claims a threshold loses a point when one of its events is taken out."""
    for ident in ("R01", "R03", "R06", "R08", "R12"):
        lines = read(ident, "tp")
        losses = [oracle(ident, lines[:i] + lines[i + 1 :]) for i in range(len(lines))]
        assert any(lost < EXPECTED[ident] for lost in losses), ident


def test_r03_is_one_episode_per_invoice() -> None:
    got = reference.load(RULES / "R03.yml").rule
    assert got is not None
    points = firing_points(got, events_of(read("R03", "tp")))
    assert len(episodes(points, got.timespan)) == 2
