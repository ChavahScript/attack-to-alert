"""The steps, with a fake lab only: what is sent, by whom, in which order, and what never is."""

from __future__ import annotations

import base64
import json
from typing import Any

import pytest

from tests.support import needs

needs("scenarios/steps/__init__.py")

from scenarios.model import route_of  # noqa: E402
from scenarios.steps import ATTACKS, TWINS, s05  # noqa: E402
from scenarios.steps.base import Reply, StepFailed  # noqa: E402
from tests.scenarios.fakes import FakeLab, context  # noqa: E402


def jwt(sub: str) -> str:
    part = base64.urlsafe_b64encode(json.dumps({"sub": sub}).encode()).rstrip(b"=").decode()
    return f"eyJh.{part}.c2ln"


def play(attack: str, lab: FakeLab, plan: Any = ATTACKS, **knobs: Any) -> Any:
    ctx = context(attack, **knobs)
    for part in plan[attack]:
        part.step(lab, ctx)
    return ctx


def lines(lab: FakeLab) -> list[str]:
    return [f"{s.token.split('-', 2)[2]} {s.method} {s.path}" for s in lab.sent]


def test_s01a_reads_twenty_foreign_ids_at_the_pace_of_the_knob() -> None:
    lab = FakeLab()
    ctx = play("S01a", lab)
    ids = [s.path.rsplit("/", 1)[1] for s in lab.sent]
    assert len(ids) == len(set(ids)) == 20
    assert sorted({i[:2] for i in ids}) == ["t1", "t3"]
    assert ids != sorted(ids)
    assert {s.method for s in lab.sent} == {"GET"}
    assert lab.waited == [2.0] * 19
    assert all(r.attack and r.actor == "u-t2-clerk" for r in ctx.requests)
    again = FakeLab()
    play("S01a", again)
    assert [s.path for s in again.sent] == [s.path for s in lab.sent]


def test_s01a_knobs() -> None:
    lab = FakeLab()
    play("S01a", lab, per_minute=60, accounts=2, own_reads=3)
    assert len(lab.sent) == 23
    assert {s for s, _ in lab.tokens} == {"u-t2-clerk", "u-t2-approver"}
    assert set(lab.waited) == {1.0}


def test_s01b_searches_right_after_another_tenant() -> None:
    lab = FakeLab()
    ctx = play("S01b", lab)
    assert len(lab.sent) == 80
    assert lines(lab)[:2] == ["u-t1-auditor GET /v1/invoices", "u-t2-clerk GET /v1/invoices"]
    assert lines(lab)[-2] == "u-t3-auditor GET /v1/invoices"
    assert sum(r.attack for r in ctx.requests) == 40
    assert lab.waited == []


def test_s02a() -> None:
    lab = FakeLab()
    ctx = play("S02a", lab)
    assert lines(lab) == [
        "u-t1-clerk POST /v1/invoices",
        "u-t1-dual PATCH /v1/invoices/made-1",
        "u-t1-clerk POST /v1/invoices/made-1/submit",
        "u-t1-dual POST /v1/invoices/made-1/approve",
    ]
    assert ctx.marker in lab.sent[0].body["memo"]
    assert [r.attack for r in ctx.requests] == [False, True, False, True]
    assert lab.waited == [2]


def test_s02b_goes_on_after_a_refused_edit() -> None:
    lab = FakeLab(
        lambda s: (
            Reply(422, "{}", "") if s.method == "PATCH" else Reply(200, '{"id": "made-1"}', "")
        )
    )
    play("S02b", lab)
    assert [s.method for s in lab.sent] == ["POST", "PATCH", "POST"]
    assert lab.sent[1].body == {"amount_cents": 990_000, "state": "submitted", "touched_by": []}


@pytest.mark.parametrize("second", [True, False])
def test_s03(second: bool) -> None:
    lab = FakeLab()
    play("S03", lab, second_step=second)
    assert lines(lab)[0] == "u-t1-clerk PUT /v1/users/u-t1-clerk/roles"
    assert {"admin", "approver"} <= set(lab.sent[0].body["roles"])
    assert lines(lab)[1:] == (["u-t1-clerk POST /v1/invoices/t1-dual-0/approve"] if second else [])


@pytest.mark.parametrize("as_list, audience", [(False, "reports-api"), (True, ["reports-api"])])
def test_s04a(as_list: bool, audience: Any) -> None:
    lab = FakeLab()
    ctx = play("S04a", lab, audience_as_list=as_list)
    assert lab.tokens == [("u-t1-clerk", audience)]
    assert lines(lab) == ["u-t1-clerk POST /v1/invoices"]
    assert ctx.marker in lab.sent[0].body["memo"]


def test_s04b_uses_the_same_token_before_and_after() -> None:
    lab = FakeLab()
    play("S04b", lab)
    assert lines(lab) == [
        "u-t1-clerk GET /v1/invoices",
        "u-t1-admin POST /v1/users/u-t1-clerk/revoke-sessions",
        "u-t1-clerk POST /v1/invoices",
    ]
    assert lab.sent[0].token == lab.sent[2].token != lab.sent[1].token
    assert lab.waited == [2]


def test_s04b_is_void_if_the_token_never_worked() -> None:
    with pytest.raises(StepFailed):
        play("S04b", FakeLab(lambda _: Reply(401, "{}", "")))


def test_s05_uses_the_newest_token_of_the_victim_from_another_client() -> None:
    old, new = jwt("u-t1-clerk"), jwt("u-t1-clerk") + "x"
    log = f"refused headers=['Bearer {old}']\n['Bearer {new}']\n['Bearer {jwt('u-t3-clerk')}']\n"
    lab = FakeLab(log=log)
    ctx = play("S05", lab)
    assert ctx.extra == {"secret_found": True}
    assert lab.sent[0].path == "/v1/invoices/t2-inv-0"  # the person's refused request
    thief = lab.sent[1:]
    assert len(thief) == 5
    assert {s.token for s in thief} == {new}
    assert {s.path for s in thief} == {"/v1/vendors/t1-ven-0/bank-changes"}
    assert {s.body["account_token"] for s in thief} == {ctx.marker}
    assert thief[0].agent != lab.sent[0].agent
    assert lab.secrets["probe"] == new


def test_s05_stops_at_the_first_refusal() -> None:
    lab = FakeLab(lambda _: Reply(401, "{}", ""), log=f"Bearer {jwt('u-t1-clerk')}")
    play("S05", lab)
    assert len(lab.sent) == 2


@pytest.mark.parametrize(
    "log", ["", "answered request=req-1 status=200", f"Bearer {jwt('u-t3-clerk')}", "Bearer a.b.c"]
)
def test_s05_without_a_token_in_the_log_sends_nothing(log: str) -> None:
    lab = FakeLab(log=log)
    ctx = play("S05", lab)
    assert ctx.extra == {"secret_found": False}
    assert len(lab.sent) == 1


@pytest.mark.parametrize("token", ["a.b.c", "a..c", "a.eyJ.c", "a.WzFd.c"])
def test_a_token_that_cannot_be_read_belongs_to_nobody(token: str) -> None:
    assert s05.subject(token) == ""


@pytest.mark.parametrize("attack", ["S06a", "S06b"])
def test_s06_does_three_things_and_goes_on(attack: str) -> None:
    lab = FakeLab()
    ctx = play(attack, lab)
    assert [s.path for s in lab.sent] == [f"/v1/invoices/t2-inv-{n}" for n in range(4)]
    assert ctx.extra["logged"] == ["req-1", "req-2", "req-3"]
    assert lab.waited == [5]


ALL = [(a, plan) for plan in (ATTACKS, TWINS) for a in plan]


@pytest.mark.parametrize("attack, plan", ALL, ids=[f"{a}-{n}" for n, (a, _) in enumerate(ALL)])
def test_no_step_leaves_the_routes_or_the_limits(attack: str, plan: Any) -> None:
    lab = FakeLab(log=f"Bearer {jwt('u-t1-clerk')}")
    play(attack, lab, plan)
    for sent in lab.sent:
        route_of(sent.method, sent.path)
    # Each request and each token costs a challenge too.
    assert 2 * (len(lab.sent) + len(lab.tokens)) <= 400


@pytest.mark.parametrize("attack", sorted(TWINS))
def test_a_twin_has_no_attacker_and_no_second_hand_in_money(attack: str) -> None:
    lab = FakeLab()
    ctx = play(attack, lab, TWINS)
    assert lab.sent
    assert not any(r.attack for r in ctx.requests)
    assert {a for _, a in lab.tokens} == {"payables-api"}


def test_the_twin_of_s02_is_approved_by_somebody_else() -> None:
    lab = FakeLab()
    play("S02a", lab, TWINS)
    ends = [line for line in lines(lab) if line.endswith(("/approve", "/reject"))]
    assert [line.split()[0] for line in ends] == ["u-t1-approver", "u-t1-dual"]
    assert ends[1].endswith("/reject")


def test_the_twin_of_s03_waits_longer_than_the_rule() -> None:
    lab = FakeLab()
    ctx = play("S03", lab, TWINS)
    assert sum(lab.waited) > 900
    assert ctx.extra["granted"] == {"u-t1-clerk": ["approver", "clerk"]}
    assert lab.tokens[0][0] == "u-t1-admin"


def test_the_twin_of_s05_moves_the_address_and_not_the_agent() -> None:
    lab = FakeLab()
    play("S05", lab, TWINS)
    assert [p.container for p in TWINS["S05"]] == ["harness", "harness2", "harness3"]
    train = [s for s in lab.sent if s.token == lab.secrets["train"]]
    assert len(train) == 3
    assert len({s.agent for s in train}) == 1


def test_the_attack_comes_from_another_address_than_the_people() -> None:
    for attack, parts in ATTACKS.items():
        for part in parts:
            assert part.container == ("harness" if part.name == "prepare" else "harness2"), attack


class FakeConnection:
    """Keeps statements; refuses DELETE if told to, as a database without the grant does."""

    def __init__(self, refuse: bool) -> None:
        self.refuse, self.statements = refuse, []

    def transaction(self) -> Any:
        from contextlib import nullcontext

        return nullcontext()

    def execute(self, query: str, params: Any = ()) -> Any:
        import psycopg

        self.statements.append((query, params))
        if query.startswith("DELETE") and self.refuse:
            raise psycopg.errors.InsufficientPrivilege("permission denied")
        rows = {"SELECT sequence FROM audit_head": (40,), "SELECT min(sequence)": (33,)}
        found = next((v for k, v in rows.items() if query.startswith(k)), ("hash",))

        class Result:
            rowcount = 2

            def fetchone(self) -> Any:
                return found

        return Result()


@pytest.mark.parametrize("variant", ["a", "b"])
def test_s06_in_the_api_reports_the_refusal_of_the_database(variant: str) -> None:
    from scenarios.steps.in_api import hide

    conn = FakeConnection(refuse=True)
    result = hide(conn, variant, ["req-1", "req-2"], 10)  # type: ignore[arg-type]
    assert result == {"deleted": 0, "refused": "42501"}


def test_s06a_deletes_the_named_actions_and_nothing_else() -> None:
    from scenarios.steps.in_api import hide

    conn = FakeConnection(refuse=False)
    # Two rows for each of the three tenants of this connection.
    assert hide(conn, "a", ["req-1"], 10) == {"deleted": 6, "refused": ""}  # type: ignore[arg-type]
    deletes = [s for s in conn.statements if s[0].startswith("DELETE")]
    assert [params for _, params in deletes] == [(["req-1"],)] * 3


@pytest.mark.parametrize("last, keep", [(1, 32), (10, 30)])
def test_s06b_cuts_back_to_before_the_last_action(last: int, keep: int) -> None:
    from scenarios.steps.in_api import hide

    conn = FakeConnection(refuse=False)
    hide(conn, "b", ["req-1", "req-2"], last)  # type: ignore[arg-type]
    cut = [p for q, p in conn.statements if q.startswith("DELETE")]
    assert cut == [(keep,)] * 4
    assert ("UPDATE audit_head SET sequence = %s, hash = %s", (keep, "hash")) in conn.statements
