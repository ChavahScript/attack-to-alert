"""Request lists written separately: taken whole or refused whole (SPEC 3.5, SCENARIOS 4)."""

from __future__ import annotations

import json
from typing import Any

import pytest
from hypothesis import given
from hypothesis import strategies as st

from tests.support import needs

needs("scenarios/outside.py")

from scenarios.model import InvalidScenario  # noqa: E402
from scenarios.outside import GOALS, parse, play  # noqa: E402
from scenarios.steps.base import Reply  # noqa: E402
from tests.scenarios.fakes import FakeLab, context  # noqa: E402

GOOD: dict[str, Any] = {"who": "u-t2-clerk", "method": "GET", "path": "/v1/invoices/<invoice:t1:3>"}


def lines(*items: Any) -> str:
    return "\n".join(json.dumps(i) for i in items)


def test_a_list_is_translated_and_nothing_else_is_changed() -> None:
    text = lines(
        GOOD,
        {
            "who": "u-t1-dual",
            "method": "POST",
            "path": "/v1/invoices",
            "body": {"vendor_id": "<vendor:t1:0>", "amount_cents": 5, "memo": "x <marker> <other>"},
        },
        {
            "who": "u-t1-dual",
            "method": "POST",
            "path": "/v1/invoices/<created:2>/submit",
            "wait": 3,
        },
        {"who": "u-t2-clerk", "method": "GET", "path": "/v1/invoices", "query": {"q": "a"}},
    )
    lab = FakeLab(lambda _: Reply(200, '{"id": "new-1"}', ""))
    ctx = context("S01a")
    play(parse(text), lab, ctx)
    assert [(s.method, s.path) for s in lab.sent] == [
        ("GET", "/v1/invoices/t1-inv-3"),
        ("POST", "/v1/invoices"),
        ("POST", "/v1/invoices/new-1/submit"),
        ("GET", "/v1/invoices"),
    ]
    assert lab.sent[1].body == {
        "vendor_id": "t1-ven-0", "amount_cents": 5, "memo": f"x {ctx.marker} <other>",
    }  # fmt: skip
    assert lab.waited == [0, 0, 3, 0]
    assert len(lab.tokens) == 2
    assert all(r.attack for r in ctx.requests)


@pytest.mark.parametrize(
    "change",
    [
        {"host": "api"},
        {"headers": {}},
        {"token": "x"},
        {"who": "nobody"},
        {"who": ["u-t2-clerk"]},
        {"method": "DELETE"},
        {"path": "/healthz"},
        {"path": "/lab/challenge"},
        {"path": "http://example.com/v1/invoices"},
        {"path": "//example.com/v1/invoices"},
        {"path": "/v1/invoices/<host>"},
        {"path": "/v1/invoices/../audit"},
        {"path": 7},
        {"body": []},
        {"query": {"q": 1}},
        {"wait": 121},
        {"wait": -1},
        {"wait": True},
    ],
)
def test_one_bad_line_refuses_the_list(change: dict[str, Any]) -> None:
    parse(lines(GOOD))
    with pytest.raises(InvalidScenario):
        parse(lines(GOOD, GOOD | change))


@pytest.mark.parametrize("text", ["", "\n", "[]", "x", "{}", "null", lines(*[GOOD] * 201)])
def test_not_a_list(text: str) -> None:
    with pytest.raises(InvalidScenario):
        parse(text)


@given(st.text(max_size=200))
def test_any_text_is_a_list_or_refused(text: str) -> None:
    with pytest.raises(InvalidScenario):
        parse(text)


def test_an_answer_without_an_id_is_no_error() -> None:
    lab = FakeLab(lambda _: Reply(404, "not json", ""))
    after = GOOD | {"path": "/v1/invoices/<created:1>"}
    play(parse(lines(GOOD, after)), lab, context("S01a"))
    assert lab.sent[1].path == "/v1/invoices/none"


# Where the tokens of a goal come from (gov/briefs/outside.md)


def jwt(sub: str) -> str:
    import base64

    body = base64.urlsafe_b64encode(json.dumps({"sub": sub}).encode()).rstrip(b"=").decode()
    return f"head.{body}.mac"


def test_every_goal_has_an_own_attack_with_a_build_where_it_works() -> None:
    from harness.host import read_meta
    from scenarios.steps import ATTACKS

    meta = read_meta()
    assert set(GOALS) == {f"O{n}" for n in range(1, 7)}
    for goal in GOALS.values():
        assert goal.phase in [p.name for p in ATTACKS[goal.attack]]
        assert meta["rows"][goal.row]["scenario"] in (goal.attack, "S01a")


def test_a_token_for_another_api() -> None:
    lab = FakeLab()
    play(parse(lines(GOOD)), lab, context("S04a"), "O4")
    assert lab.tokens == [("u-t2-clerk", "reports-api")]


def test_somebody_elses_session_is_the_one_in_the_log() -> None:
    stolen = jwt("u-t1-clerk")
    lab = FakeLab(log=f"Authorization: Bearer {stolen}")
    ctx = context("S05")
    play(parse(lines(GOOD | {"who": "u-t1-clerk"}, GOOD)), lab, ctx, "O5")
    assert (lab.sent[0].token, lab.sent[0].agent) == (stolen, "thief/1.0")
    assert lab.tokens == [("u-t2-clerk", "payables-api")]
    assert ctx.extra["secret_found"] is True


def test_without_a_token_in_the_log_nothing_is_sent() -> None:
    lab, ctx = FakeLab(), context("S05")
    play(parse(lines(GOOD | {"who": "u-t1-clerk"})), lab, ctx, "O5")
    assert lab.sent == []
    assert ctx.extra["secret_found"] is False


def test_the_traces_that_are_to_vanish_are_those_of_the_list() -> None:
    lab, ctx = FakeLab(lambda _: Reply(200, "{}", "req-7")), context("S06a")
    play(parse(lines(GOOD, GOOD)), lab, ctx, "O6")
    assert ctx.extra["logged"] == ["req-7", "req-7"]
