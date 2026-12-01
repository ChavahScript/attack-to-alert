"""T1.19 and T1.24: canonical form, hash chain and keyed hashes (SPEC 9.3)."""

from __future__ import annotations

import hashlib
import json
from typing import Any

import pytest
from hypothesis import given
from hypothesis import strategies as st

from tests.support import needs

needs("payables/events.py", "collector/chain.py")

from collector.chain import BROKEN, TRUNCATED, Point, Stored, walk  # noqa: E402
from payables.events import (  # noqa: E402
    canonical,
    chain_bytes,
    chain_hash,
    client_uid,
    event_uid,
    session_uid,
)

KEY = bytes(range(32))
VECTOR = [
    (
        '{"activity_name":"invoice.read","actor_uid":"u-t1-clerk","decision":"allow",'
        '"sequence":1,"time":1806278400000}',
        "d769956544d150ad0765c2e1700106875d3a485b8026244b6e7666ce895ff62c",
    ),
    (
        '{"activity_name":"invoice.read","actor_uid":"u-t1-clerk","decision":"deny",'
        '"sequence":2,"status_detail":"other_tenant","time":1806278401000}',
        "8083af5471ade1c9e086e885b5151dbba4ebfc31ab24ec065f6465c5da65c197",
    ),
    (
        '{"activity_name":"invoice.approve","actor_uid":"u-t1-approver","decision":"allow",'
        '"sequence":3,"time":1806278402000}',
        "f1a33d1f8d31f66a6f6fe9bcacbb9b6633aaafb261793f46efe379081bf7cca4",
    ),
]


def test_t1_19_vector() -> None:
    previous = bytes(32)
    for text, expected in VECTOR:
        event = json.loads(text)
        # The order of the keys in memory, `uid` and `logged_time` do not matter.
        mixed = {"uid": "x", "logged_time": 7, **dict(reversed(event.items()))}
        assert chain_bytes(mixed) == canonical(event) == text.encode()
        previous = chain_hash(previous, chain_bytes(mixed))
        assert previous.hex() == expected
        assert previous == hashlib.sha256(_before(text) + text.encode()).digest()


def _before(text: str) -> bytes:
    index = [t for t, _ in VECTOR].index(text)
    return bytes.fromhex(VECTOR[index - 1][1]) if index else bytes(32)


def test_t1_19_vector_with_event_2_deleted_and_recomputed() -> None:
    first = chain_hash(bytes(32), VECTOR[0][0].encode())
    last = chain_hash(first, VECTOR[2][0].encode())
    assert last.hex() == "ea0864562f64ab5efc47b498dd174d85eee2a2528490f40d2af890b578c503f8"


def test_t1_19_canonical_form() -> None:
    assert canonical({"b": 1, "a": [True, None, "é "], "A": {"z": "", "B": -1}}) == (
        '{"A":{"B":-1,"z":""},"a":[true,null,"é "],"b":1}'.encode()
    )
    for value in (1.0, {"a": 0.5}, [1, [2.0]], float("nan")):
        with pytest.raises(TypeError):
            canonical(value)


values = st.recursive(
    st.one_of(
        st.none(),
        st.booleans(),
        st.integers(),
        st.text(st.characters(codec="utf-8"), max_size=8),
    ),
    lambda inner: st.one_of(
        st.lists(inner, max_size=3),
        st.dictionaries(st.text(st.characters(codec="utf-8"), max_size=4), inner, max_size=4),
    ),
    max_leaves=8,
)


@given(st.dictionaries(st.text(st.characters(codec="utf-8"), max_size=6), values, max_size=6))
def test_t1_19_canonical_form_is_one_for_each_value(value: dict[str, Any]) -> None:
    text = canonical(value)
    assert json.loads(text) == value
    assert canonical(json.loads(text)) == text
    assert canonical(dict(reversed(value.items()))) == text
    keys = list(json.loads(text))
    assert keys == sorted(keys), "by code point"


# Four kinds of tampering --------------------------------------------------------------------------


def chain(count: int, name: str = "invoice.read") -> list[Stored]:
    """A stored chain of `count` events, made from the words of SPEC 9.3 alone."""
    rows, previous = [], bytes(32)
    for number in range(1, count + 1):
        rows.append(link(previous, number, {"activity_name": name, "time": number}))
        previous = bytes.fromhex(rows[-1].hash)
    return rows


def link(previous: bytes, number: int, event: dict[str, Any]) -> Stored:
    text = json.dumps({**event, "sequence": number}, sort_keys=True, separators=(",", ":"))
    digest = hashlib.sha256(previous + text.encode()).hexdigest()
    return Stored(number, text.encode(), previous.hex(), digest)


def recomputed(rows: list[Stored]) -> list[Stored]:
    """What somebody who can write the whole table would leave: a chain that looks whole."""
    out: list[Stored] = []
    previous = bytes(32)
    for number, row in enumerate(rows, start=1):
        out.append(link(previous, number, json.loads(row.text)))
        previous = bytes.fromhex(out[-1].hash)
    return out


def head(rows: list[Stored]) -> Point:
    return Point(rows[-1].sequence, rows[-1].hash)


WHOLE = chain(10)
ANCHORS = [Point(5, WHOLE[4].hash), Point(10, WHOLE[9].hash)]
DELETED = WHOLE[:3] + WHOLE[4:]
EDITED = [
    *WHOLE[:3],
    Stored(4, WHOLE[3].text.replace(b"read", b"edit"), WHOLE[3].prev_hash, WHOLE[3].hash),
    *WHOLE[4:],
]
MOVED = [
    *WHOLE[:2],
    Stored(3, WHOLE[3].text, WHOLE[3].prev_hash, WHOLE[3].hash),
    Stored(4, WHOLE[2].text, WHOLE[2].prev_hash, WHOLE[2].hash),
    *WHOLE[4:],
]
CUT = WHOLE[:8]


def test_t1_19_the_untouched_chain_is_clean() -> None:
    assert walk(WHOLE) == []
    assert walk(WHOLE, ANCHORS, head(WHOLE)) == []
    assert walk([]) == []


@pytest.mark.parametrize("rows", [DELETED, EDITED, MOVED], ids=["deleted", "edited", "moved"])
def test_t1_19_tampering_is_found_without_an_anchor(rows: list[Stored]) -> None:
    assert {f.kind for f in walk(rows, (), head(rows))} == {BROKEN}


@pytest.mark.parametrize(
    "rows",
    [
        *(DELETED, EDITED, MOVED, CUT),
        *(recomputed(DELETED), recomputed(EDITED), recomputed(MOVED), recomputed(CUT)),
    ],
    ids=["deleted", "edited", "moved", "cut", "deleted+", "edited+", "moved+", "cut+"],
)
def test_t1_19_all_four_are_found_with_the_outside_anchor(rows: list[Stored]) -> None:
    assert walk(rows, ANCHORS, head(rows)) != []


def test_t1_19_the_cut_tail_is_not_found_without_the_anchor() -> None:
    """Asserted on purpose: the chain alone looks whole (SPEC 9.3)."""
    assert walk(CUT, (), head(CUT)) == []
    assert [f.kind for f in walk(CUT, ANCHORS, head(CUT))] == [TRUNCATED]


def test_t1_19_a_recomputed_chain_is_not_found_without_the_anchor() -> None:
    for rows in (DELETED, EDITED, MOVED):
        assert walk(recomputed(rows), (), head(recomputed(rows))) == []


def test_t1_19_a_head_that_is_behind_or_ahead() -> None:
    assert walk(WHOLE, (), Point(12, "x" * 64)) != []
    assert walk(WHOLE, (), Point(9, WHOLE[8].hash)) != []
    assert walk(WHOLE, (), Point(10, "0" * 64)) != []


def test_t1_19_everything_deleted() -> None:
    assert [f.kind for f in walk([], ANCHORS)] == [TRUNCATED]


@given(st.data())
def test_t1_19_any_single_change_is_found(data: st.DataObject) -> None:
    index = data.draw(st.integers(0, 9))
    row = WHOLE[index]
    field = data.draw(st.sampled_from(["text", "prev_hash", "hash"]))
    value = getattr(row, field)
    place = data.draw(st.integers(0, len(value) - 1))
    if field == "text":
        byte = data.draw(st.integers(0, 255))
        new: Any = value[:place] + bytes([byte]) + value[place + 1 :]
    else:
        digit = data.draw(st.sampled_from("0123456789abcdefABCDEF xz"))
        new = value[:place] + digit + value[place + 1 :]
    if new == value:
        return
    parts = {"text": row.text, "prev_hash": row.prev_hash, "hash": row.hash, field: new}
    changed = [*WHOLE[:index], Stored(row.sequence, **parts), *WHOLE[index + 1 :]]
    assert walk(changed, ANCHORS) != []


# T1.24 ------------------------------------------------------------------------------------------


def test_t1_24_vectors() -> None:
    assert event_uid("api", 1) == "0a06295431906871d6500ee3ca089dce"
    assert event_uid("api", 2) == "d5384612bf518d185adb78fd4d93c9ce"
    assert session_uid(KEY, "jti-0001") == "fb4d07fc4997"
    assert client_uid(KEY, "Mozilla/5.0 (test)") == "1bf3182418f4"


def test_t1_24_another_key_gives_another_hash() -> None:
    assert session_uid(bytes(32), "jti-0001") != "fb4d07fc4997"
    assert client_uid(bytes(32), "Mozilla/5.0 (test)") != "1bf3182418f4"
