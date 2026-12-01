"""T4.13, T4.14: matcher and condition parser on the rows of SPEC 10.2 and 10.3, and compared with
the second reading of `reference.py` on random selections and conditions."""

from __future__ import annotations

from typing import Any

import pytest
import yaml
from hypothesis import example, given
from hypothesis import strategies as st

from tests.engine import reference
from tests.engine.cases import CX, CX_TRUTH, ERROR, MX, MX_EVENT
from tests.support import needs

needs("engine/match.py", "engine/cond.py")

from engine import cond, match  # noqa: E402


def is_load_error(error: BaseException) -> bool:
    return type(error).__name__ == "LoadError"


def engine_match(obj: Any, fields: Any) -> bool | str:
    try:
        chosen = match.load_selection(obj)
    except Exception as error:
        if not is_load_error(error):
            raise
        return ERROR
    found = match.matches(chosen, fields)
    assert isinstance(found, bool)
    return found


def engine_condition(text: Any, truth: dict[str, bool]) -> bool | str:
    try:
        node = cond.parse(text, list(truth))
    except Exception as error:
        if not is_load_error(error):
            raise
        return ERROR
    found = cond.evaluate(node, truth)
    assert isinstance(found, bool)
    return found


@pytest.mark.parametrize("ident, text, expected", MX, ids=[m[0] for m in MX])
def test_t4_13(ident: str, text: str, expected: bool | str) -> None:
    assert engine_match(yaml.safe_load(text), MX_EVENT) == expected


@pytest.mark.parametrize("ident, text, expected", CX, ids=[c[0] for c in CX])
def test_t4_14(ident: str, text: str, expected: bool | str) -> None:
    assert engine_condition(text, CX_TRUTH) == expected


def test_t4_14_an_empty_condition_in_other_spellings() -> None:
    for text in (" ", "\t", None, [], ["a", "b"], 1, True):
        assert engine_condition(text, CX_TRUTH) == ERROR


# ------------------------------------------------------------------------- against the reference

NAMES = ["text", "list", "num", "zero", "flag", "nil", "absent", "map.in", "map.nil", "map.gone"]
words = st.sampled_from(
    ["a", "A", "ab", "a*", "?", "*", "a\\*", "\\", "\\\\", "\\\\*", "0", "10", ""]
)
event_texts = st.sampled_from(["a", "A", "ab", "b", "a*", "\\", "\\x", "0", "10", "?", ""])
event_scalars = st.one_of(event_texts, st.integers(-1, 11), st.booleans(), st.none())
rule_scalars = st.one_of(words, st.integers(-1, 11), st.booleans(), st.none())
MODS = ["contains", "startswith", "endswith", "all", "cased", "exists", "gt", "gte", "lt", "lte"]
MODS += ["fieldref", "neq", "re", "base64"]


@st.composite
def fields_(draw: st.DrawFn) -> dict[str, Any]:
    out: dict[str, Any] = {
        "text": draw(event_texts),
        "num": draw(st.integers(-1, 11)),
        "zero": 0,
        "flag": draw(st.booleans()),
        "nil": None,
        "list": draw(st.lists(event_texts, max_size=3)),
        "map": {"in": draw(event_scalars), "nil": None},
    }
    return out


# Forms about which SPEC 10.2 says nothing are left out: text modifiers with a value that is not
# text, modifiers given twice or against each other, and lists and booleans with `fieldref`.
SENSIBLE = [
    [],
    ["cased"],
    ["contains"],
    ["startswith"],
    ["endswith"],
    ["contains", "all"],
    ["startswith", "all"],
    ["contains", "cased"],
    ["all"],
    ["re"],
    ["neq"],
    ["base64offset", "contains"],
]


@st.composite
def item(draw: st.DrawFn) -> tuple[str, Any]:
    name = draw(st.sampled_from(NAMES))
    kind = draw(st.sampled_from(["value", "value", "value", "order", "exists", "ref"]))
    if kind == "order":
        op = draw(st.sampled_from(["gt", "gte", "lt", "lte"]))
        return f"{name}|{op}", draw(st.integers(-1, 11))
    if kind == "exists":
        return f"{name}|exists", draw(st.booleans())
    if kind == "ref":
        left = draw(st.sampled_from(["text", "num", "nil", "absent", "map.gone"]))
        right = draw(st.sampled_from(["text", "num", "zero", "absent", "map.gone"]))
        return f"{left}|{draw(st.sampled_from(['fieldref', 'fieldref|neq']))}", right
    mods = draw(st.sampled_from(SENSIBLE))
    part = {"contains", "startswith", "endswith"} & set(mods)
    one = words if part or "cased" in mods else rule_scalars
    value = draw(st.one_of(one, st.lists(one, min_size=2, max_size=3)))
    return "|".join([name, *mods]), value


maps = st.lists(item(), min_size=1, max_size=2).map(dict)
selections = st.one_of(maps, maps, st.lists(maps, min_size=1, max_size=2))


def reference_match(obj: Any, fields: Any) -> bool | str:
    try:
        return bool(reference.selection(obj)(fields))
    except reference.NotAccepted:
        return ERROR


@given(selections, fields_())
@example({"text": "a\\*"}, {"text": "a*"})
@example({"num": "1*"}, {"num": 10})
@example({"list": "b"}, {"list": ["a", "b"]})
@example({"list|contains|all": ["a", "b"]}, {"list": ["xa", "b"]})
@example({"list": None}, {"list": []})
@example({"text": [None, "a"]}, {"num": 1})
@example({"flag": 1}, {"flag": True})
@example({"num": True}, {"num": 1})
def test_matcher_equals_the_second_reading(obj: Any, fields: dict[str, Any]) -> None:
    assert engine_match(obj, fields) == reference_match(obj, fields)


TRUTH = st.fixed_dictionaries({n: st.booleans() for n in ("a", "b", "sel_x", "sel_y", "_h")})
atoms = st.sampled_from(
    [
        "a",
        "b",
        "sel_x",
        "_h",
        "1 of sel_*",
        "all of sel_*",
        "1 of them",
        "all of them",
        "1 of a",
        "all of _*",
        "1 of s*_*",
        "c",
        "2 of them",
        "1 of x*",
        "any of them",
    ]
)
expressions = st.recursive(
    atoms,
    lambda inner: st.one_of(
        st.tuples(inner, st.sampled_from(["and", "or"]), inner).map(" ".join),
        inner.map(lambda x: f"not {x}"),
        inner.map(lambda x: f"({x})"),
        inner.map(lambda x: f"( {x} )"),
    ),
    max_leaves=5,
)
noise = st.lists(
    st.sampled_from(
        ["a", "b", "and", "or", "not", "(", ")", "1", "of", "all", "them", "sel_*", "|"]
    ),
    max_size=7,
).map(" ".join)


@given(st.one_of(expressions, noise), TRUTH)
@example("not a and b", {"a": False, "b": False, "sel_x": False, "sel_y": False, "_h": False})
def test_conditions_equal_the_second_reading(text: str, truth: dict[str, bool]) -> None:
    try:
        expected: bool | str = bool(reference.condition(text, list(truth))(truth))
    except reference.NotAccepted:
        expected = ERROR
    assert engine_condition(text, truth) == expected
