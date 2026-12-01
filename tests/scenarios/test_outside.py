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
from scenarios.outside import parse, play  # noqa: E402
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
