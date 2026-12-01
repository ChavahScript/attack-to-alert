"""T3.24, T4.26: the numbers of SPEC 11.5."""

from __future__ import annotations

from math import comb, exp, factorial, inf

import pytest
from hypothesis import given
from hypothesis import strategies as st

from tests.support import needs

needs("evalkit/score.py")

from evalkit.score import mcnemar_exact, percentile, poisson_upper, wilson  # noqa: E402


@pytest.mark.parametrize(
    "k, n, low, high",
    [
        (27, 27, 87.5, 100.0),
        (20, 27, 55.3, 86.8),
        (18, 18, 82.4, 100.0),
        (9, 9, 70.1, 100.0),
        (6, 9, 35.4, 87.9),
        (10, 10, 72.2, 100.0),
        (0, 20, 0.0, 16.1),
        (30, 30, 88.6, 100.0),
    ],
)
def test_t3_24_wilson(k: int, n: int, low: float, high: float) -> None:
    assert wilson(k, n) == (low, high)


def test_t3_24_wilson_of_nothing_is_nothing() -> None:
    assert wilson(0, 0) is None
    for k, n in ((-1, 5), (6, 5)):
        with pytest.raises(ValueError):
            wilson(k, n)


@given(st.integers(1, 400), st.data())
def test_wilson_holds_its_properties(n: int, data: st.DataObject) -> None:
    k = data.draw(st.integers(0, n))
    found, mirrored = wilson(k, n), wilson(n - k, n)
    assert found is not None
    assert mirrored is not None
    assert 0 <= found[0] <= 100 * k / n + 0.05
    assert 100 * k / n - 0.05 <= found[1] <= 100
    assert found[0] == pytest.approx(100 - mirrored[1], abs=0.11)


def test_t4_26_percentile_keeps_the_misses() -> None:
    values = [12, 3, inf, 2, 5, 9, 30, inf, 7, 4, 3, inf]
    assert percentile(values, 50) == 7
    assert percentile(values, 90) == inf
    assert percentile([4], 50) == percentile([4], 1) == percentile([4], 100) == 4
    for bad in (([], 50), ([1], 0), ([1], 101)):
        with pytest.raises(ValueError):
            percentile(*bad)


@given(st.lists(st.integers(0, 50), min_size=1, max_size=40), st.integers(1, 100))
def test_percentile_is_the_smallest_value_with_enough_below(values: list[int], q: int) -> None:
    got = percentile(values, q)
    assert got in values
    assert sum(v <= got for v in values) * 100 >= q * len(values)
    assert sum(v < got for v in values) * 100 < q * len(values)


@pytest.mark.parametrize("k, expected", [(0, 1.50), (1, 2.37), (2, 3.15)])
def test_t4_26_poisson_upper_in_two_days(k: int, expected: float) -> None:
    assert round(poisson_upper(k, 2), 2) == expected


@pytest.mark.parametrize("k", [0, 1, 5, 20, 100])
def test_poisson_upper_leaves_five_percent_below(k: int) -> None:
    mean = poisson_upper(k, 1)
    below = sum(exp(-mean) * mean**i / factorial(i) for i in range(k + 1))
    assert below == pytest.approx(0.05, abs=1e-9)


@pytest.mark.parametrize(
    "b, c, p", [(6, 0, 0.03125), (5, 0, 0.0625), (9, 0, 0.00391), (7, 1, 0.07031)]
)
def test_t4_26_mcnemar(b: int, c: int, p: float) -> None:
    assert round(mcnemar_exact(b, c), 5) == p
    assert mcnemar_exact(c, b) == mcnemar_exact(b, c)


@given(st.integers(0, 40), st.integers(0, 40))
def test_mcnemar_is_the_exact_two_sided_sum(b: int, c: int) -> None:
    n = b + c
    likely = comb(n, b)
    exact = sum(comb(n, i) for i in range(n + 1) if comb(n, i) <= likely) / 2**n
    assert mcnemar_exact(b, c) == pytest.approx(min(1.0, exact))
