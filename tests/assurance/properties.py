"""SP1 to SP15 of SPEC 12.2 as functions of the module they are run on."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from tests.assurance.vectors import MAX_AGE, NOW, POPULATION, evaluate

PASSING = "PASSING"
ORDER = ["document", "static", "live", "behaviour"]


def _weighted(*values: Any) -> st.SearchStrategy[Any]:
    """The first value is as likely as all the others together."""
    return st.one_of(st.just(values[0]), st.sampled_from(values))


finished = st.one_of(
    st.integers(NOW - MAX_AGE - 3, NOW),
    st.sampled_from([NOW, NOW - 1, NOW - MAX_AGE, NOW - MAX_AGE - 1]),
)


def records(at: st.SearchStrategy[int] = finished) -> st.SearchStrategy[dict[str, Any]]:
    population = _weighted(POPULATION, POPULATION - 1, POPULATION + 1, 0)
    return st.fixed_dictionaries(
        {
            "control": _weighted("C01", "C02"),
            "kind": _weighted("behaviour", "live", "static", "document"),
            "result": _weighted("pass", "fail", "error", "not_run"),
            "at": at,
            "digest": _weighted("d1", "d0"),
            "population": population,
            "tested": population,
            "exceptions": _weighted(0, 1),
            "env": _weighted("ci", "lab", "local"),
        }
    ).map(lambda r: r | {"tested": min(r["tested"], r["population"])})


late = records(st.integers(NOW + 1, NOW + 500))
counting = records().map(
    lambda r: r | {"control": "C01", "kind": "behaviour", "env": "ci", "digest": "d1"}
)
many = st.lists(records(), max_size=5)
needs = st.sampled_from(ORDER)


def sp01(m: Any, recs: list[Any], need: str, data: Any) -> bool:
    return evaluate(m, recs, need=need) == evaluate(m, data.draw(st.permutations(recs)), need=need)


def sp02(m: Any, recs: list[Any], need: str, data: Any) -> bool:
    return evaluate(m, [], need=need, population=data.draw(st.integers(0, 20))) != PASSING


def sp03(m: Any, recs: list[Any], need: str, data: Any) -> bool:
    later = NOW + data.draw(st.integers(0, 2 * MAX_AGE))
    was = evaluate(m, recs, need=need)
    return was == PASSING or evaluate(m, recs, need=need, now=later) != PASSING


def sp04(m: Any, recs: list[Any], need: str, data: Any) -> bool:
    fail = data.draw(records()) | {"result": "fail"}
    ours = fail["control"] == "C01" and fail["env"] == "ci" and fail["digest"] == "d1"
    was, then = (evaluate(m, r, need=need) for r in (recs, [*recs, fail]))
    if ours and ORDER.index(fail["kind"]) >= ORDER.index(need):
        return then != PASSING
    # A fail that does not count never turns a status green, and leaves a green one alone.
    return (was == PASSING) == (then == PASSING)


def sp05(m: Any, recs: list[Any], need: str, data: Any) -> bool:
    fail = data.draw(counting) | {"result": "fail"}
    passes = data.draw(st.lists(counting.map(lambda r: r | {"result": "pass"}), max_size=3))
    return evaluate(m, [fail, *recs, *passes], need=need) == "FAILING"


def sp06(m: Any, recs: list[Any], need: str, data: Any) -> bool:
    return evaluate(m, recs, need=need, digest="d9") != PASSING


def sp07(m: Any, recs: list[Any], need: str, data: Any) -> bool:
    weaker = [r for r in recs if ORDER.index(r["kind"]) < ORDER.index(need)]
    strong = [r for r in recs if ORDER.index(r["kind"]) >= ORDER.index(need)]
    return evaluate(m, weaker, need=need) == "NOT_EVIDENCED" and evaluate(
        m, strong, need=need
    ) == evaluate(m, recs, need=need)


def sp08(m: Any, recs: list[Any], need: str, data: Any) -> bool:
    # A control that samples needs less than everything, and still has to know what is there.
    sample = data.draw(st.sampled_from([0, 1, POPULATION]))
    if evaluate(m, recs, need=need, min_tested=sample) != PASSING:
        return True
    more = evaluate(m, recs, need=need, min_tested=sample, population=POPULATION + 1)
    return more != PASSING


def sp09(m: Any, recs: list[Any], need: str, data: Any) -> bool:
    ours = [r for r in recs if r["env"] == "ci"]
    return evaluate(m, ours, need=need) == evaluate(m, recs, need=need) and (
        evaluate(m, [r | {"env": "local"} for r in recs], need=need, env="local") != PASSING
    )


def sp10(m: Any, recs: list[Any], need: str, data: Any) -> bool:
    return evaluate(m, [*recs, *data.draw(st.lists(late, min_size=1, max_size=3))], need=need) == (
        evaluate(m, recs, need=need)
    )


def sp11(m: Any, recs: list[Any], need: str, data: Any) -> bool:
    extra = data.draw(counting) | {"result": "pass", "exceptions": 1}
    return evaluate(m, [*recs, extra], need=need) != PASSING


def sp12(m: Any, recs: list[Any], need: str, data: Any) -> bool:
    newest = max((r["at"] for r in recs), default=0)
    return evaluate(m, recs, need=need, now=newest + MAX_AGE + 1) != PASSING


def sp13(m: Any, recs: list[Any], need: str, data: Any) -> bool:
    if evaluate(m, recs, need=need) != PASSING:
        return True
    return evaluate(m, [r | {"tested": r["tested"] - 1} for r in recs], need=need) != PASSING


def sp14(m: Any, recs: list[Any], need: str, data: Any) -> bool:
    none = [r | {"population": 0, "tested": 0} for r in recs]
    return (
        evaluate(m, recs, need=need, population=0) != PASSING
        and evaluate(m, none, need=need) != PASSING
        and evaluate(m, none, need=need, population=0) != PASSING
    )


def sp15(m: Any, recs: list[Any], need: str, data: Any) -> bool:
    others = data.draw(many)
    return evaluate(m, [*recs, *(r | {"control": "C02"} for r in others)], need=need) == (
        evaluate(m, recs, need=need)
    )


Property = Callable[[Any, list[Any], str, Any], bool]
SP: dict[str, Property] = {f"SP{n}": globals()[f"sp{n:02d}"] for n in range(1, 16)}

# Half of the lists hold a set of records that is green, so that "removes PASSING" has something to
# remove; random records are green too seldom.
green = st.lists(
    finished.map(
        lambda at: {
            "control": "C01",
            "kind": "behaviour",
            "result": "pass",
            "at": at,
            "digest": "d1",
            "population": POPULATION,
            "tested": POPULATION,
            "exceptions": 0,
            "env": "ci",
        }
    ),
    min_size=1,
    max_size=3,
)
lists = st.one_of(many, green, st.tuples(green, many).map(lambda t: [*t[0], *t[1]]))


def holds(module: Any, name: str) -> None:
    """Run one property with the examples of the active Hypothesis profile."""

    @given(recs=lists, need=needs, data=st.data())
    def run(recs: list[Any], need: str, data: Any) -> None:
        assert SP[name](module, recs, need, data)

    run()


def broken(module: Any, name: str) -> bool:
    """Whether the property fails somewhere. Fixed seed, so that a mutant's fate does not vary."""

    @settings(
        max_examples=1_000,
        derandomize=True,
        database=None,
        deadline=None,
        suppress_health_check=list(HealthCheck),
    )
    @given(recs=lists, need=needs, data=st.data())
    def run(recs: list[Any], need: str, data: Any) -> None:
        assert SP[name](module, recs, need, data)

    try:
        run()
    except AssertionError:
        return True
    return False
