"""T6.01 to T6.05: status, residual risk and trace (SPEC 12.2 to 12.4)."""

from __future__ import annotations

from itertools import product

import pytest
from hypothesis import given
from hypothesis import strategies as st

from assurance import residual, status
from assurance.status import Status
from assurance.trace import Statement, Trace, trace
from tests.assurance.mutants import MUTANTS, RESIDUAL, STATUS, Mutant, load, mutate
from tests.assurance.properties import SP, broken, holds
from tests.assurance.vectors import (
    NINE,
    RX,
    SX,
    evaluate,
    failing_rx,
    failing_sx,
    record,
    residual_of,
)


@pytest.mark.parametrize("row", SX, ids=[r[0] for r in SX])
def test_t6_01_status_examples(row):
    _, records, population, want = row
    assert evaluate(status, records, population=population) == want


def test_t6_01_count():
    assert [r[0] for r in SX] == [f"SX{n:02d}" for n in range(1, 22)]


def test_a_pass_beside_a_worse_one_of_the_same_second():
    """At equal times the worse one counts, also when both are passes (rules 4 to 6)."""
    assert evaluate(status, [record(), record(tested=16)]) == "PARTIAL"
    assert evaluate(status, [record(), record(population=16, tested=16)]) == "PARTIAL"


def test_min_tested():
    few = [record(tested=5)]
    assert evaluate(status, few, min_tested=5) == "PASSING"
    assert evaluate(status, few, min_tested=6) == "PARTIAL"


def test_unknown_values_never_count():
    assert evaluate(status, [record(kind="vibes")]) == "NOT_EVIDENCED"
    assert evaluate(status, [record()], need="vibes") == "NOT_EVIDENCED"
    assert evaluate(status, [record(result="great")]) == "NOT_EVIDENCED"
    assert evaluate(status, [record(env="local")], env="local") == "NOT_EVIDENCED"
    assert evaluate(status, [record()], population=-1) == "NO_POPULATION"


@pytest.mark.parametrize("name", SP)
def test_t6_02_properties(name):
    holds(status, name)


def test_t6_02_count():
    assert len(SP) == 15


@pytest.mark.parametrize("mutant", MUTANTS, ids=[m.name for m in MUTANTS])
def test_t6_03_mutants_die(mutant: Mutant):
    module = mutate(mutant)
    failing = failing_sx if mutant.module == STATUS else failing_rx
    killers = failing(module)
    assert killers, f"{mutant.name} survives the examples"


def test_t6_03_the_unmutated_modules_pass():
    assert len(MUTANTS) == 13
    assert failing_sx(load(STATUS)) == []
    assert failing_rx(load(RESIDUAL)) == []


# What each mutant breaks, besides examples: the property that says it.
PROPERTY_OF = {
    "ignore env": "SP9",
    "ignore kind": "SP7",
    "count unfinished records": "SP10",
    "ignore digest": "SP6",
    "newest record wins": "SP5",
    "ignore exceptions": "SP11",
    "zero population allowed": "SP14",
    "inventory mismatch allowed": "SP8",
    "partial test allowed": "SP13",
    "never stale": "SP12",
}


@pytest.mark.parametrize("name", PROPERTY_OF)
def test_t6_03_properties_notice_too(name):
    mutant = next(m for m in MUTANTS if m.name == name)
    assert broken(mutate(mutant), PROPERTY_OF[name])
    assert not broken(status, PROPERTY_OF[name])


@pytest.mark.parametrize("row", RX, ids=[r[0] for r in RX])
def test_t6_04_residual_examples(row):
    assert residual_of(residual, row) == row[-1]


def test_t6_04_vacuous_green():
    """RX04: all of no controls pass, and nothing is lowered by that."""
    assert residual.residual("HIGH", [], 2, 0) == "HIGH"


def test_t6_04_nine_cells():
    for position, *levels in NINE:
        assert [residual.inherent(position, blast) for blast in (0, 1, 2)] == levels
    with pytest.raises(KeyError):
        residual.inherent(3, 0)


blasts = st.none() | st.integers(0, 2)


@given(
    st.sampled_from(residual.LEVELS),
    st.lists(st.sampled_from(Status), max_size=3),
    blasts,
    blasts,
)
def test_t6_04_never_above_inherent(level, statuses, before, after):
    answer = residual.residual(level, statuses, before, after)
    assert residual.LEVELS.index(answer) <= residual.LEVELS.index(level)
    if any(s != Status.PASSING for s in statuses) or None in (before, after):
        assert answer == level


def test_t6_04_every_input_by_hand_rule():
    """The sentence of SPEC 12.3 written a second time, over every input with up to two controls."""
    statuses = [[], *([s] for s in Status), *([a, b] for a, b in product(Status, repeat=2))]
    for level, keys, before, after in product(
        residual.LEVELS, statuses, (None, 0, 1, 2), (None, 0, 1, 2)
    ):
        green = {Status.PASSING} == set(keys)
        measured = before is not None and after is not None
        drop = measured and after < before
        want = level
        if green and drop:
            down = {"HIGH": "MODERATE", "MODERATE": "LOW", "LOW": "LOW"}
            want = down[down[level]] if after == 0 else down[level]
        assert residual.residual(level, keys, before, after) == want


def test_t6_05_trace_example():
    statements = [
        Statement("P1.1", ("C01",)),
        Statement("P1.2", ("C04",)),
        Statement("P1.3", unenforced="nobody else reviews"),
        Statement("P2.1", ("C99",)),
        Statement("P2.2"),
    ]
    controls = {"C01": ["T3.01"], "C04": ["T1.12", "T9.99"], "C05": ["T1.18"]}
    statuses = {"C01": Status.PASSING, "C04": Status.STALE_OLD, "C05": Status.PASSING}
    assert trace(statements, controls, {"T3.01", "T1.12", "T1.18"}, statuses) == Trace(
        unknown=(("P2.1", "C99"),),
        unexplained=("P2.2",),
        unnamed=("C05",),
        missing=(("C04", "T9.99"),),
        enforced=1,
        total=5,
    )


def test_trace_of_nothing():
    assert trace([], {}, set(), {}) == Trace((), (), (), (), 0, 0)
    blank = trace([Statement("P1.1", unenforced="  ")], {}, set(), {})
    assert blank.unexplained == ("P1.1",)
    ghost = trace([Statement("P1.1", ("C99",))], {}, set(), {"C99": Status.PASSING})
    assert ghost.enforced == 0
