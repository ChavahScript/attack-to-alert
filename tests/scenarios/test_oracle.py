"""The state oracles and the truth file (SPEC 11.2, SCENARIOS 2). T3.21."""

from __future__ import annotations

import ast
import json
from dataclasses import asdict
from pathlib import Path
from typing import Any

import pytest

from tests.support import ROOT, TestDatabase, needs

needs("witness/oracle.py")

from payables.events import event_uid  # noqa: E402
from scenarios.steps import ATTACKS  # noqa: E402
from witness.main import read_state  # noqa: E402
from witness.oracle import ORACLES, State, judge, truth  # noqa: E402

MARKER = "RUNMARK-0123456789abcdef"
FOREIGN, OTHER, OWN = "CANARY-t1-00000001", "CANARY-t3-00000002", "CANARY-t2-00000003"
CANARIES = frozenset({FOREIGN, OTHER, OWN})


def request(number: int, route: str = "GET /v1/invoices/{id}", **changes: Any) -> dict[str, Any]:
    base = {
        "actor": "u-t2-clerk",
        "route": route,
        "request_id": f"req-{number}",
        "at": 1_000 + number,
        "attack": True,
        "object_id": "i-1",
        "canaries": [],
    }
    return base | changes


def record(*requests: dict[str, Any], **changes: Any) -> dict[str, Any]:
    base = {
        "marker": MARKER,
        "knobs": {},
        "requests": list(requests),
        "extra": {},
        "completed": True,
        "error": "",
    }
    return base | changes


def event(number: int, name: str = "http.request", **changes: Any) -> dict[str, Any]:
    base = {
        "activity_name": name,
        "correlation_uid": f"req-{number}",
        "sequence": 100 + number,
        "status": "Success",
        "status_code": "200",
        "decision": None,
        "session_uid": "aaaaaaaaaaaa",
        "src_ip": "172.30.77.31",
    }
    return base | changes


def denied(number: int, name: str = "invoice.read") -> list[dict[str, Any]]:
    return [
        event(number, name, decision="deny", status="Failure", status_code="404"),
        event(number, status="Failure", status_code="404"),
    ]


def judged(attack: str, rec: dict[str, Any], after: State, before: State | None = None) -> Any:
    out = judge(attack, rec, before or State(), after, CANARIES)
    return out["outcome"], out["blocked_by"], out["tenants_reached"], out["rows_reached"]


def test_there_is_an_oracle_for_each_attack() -> None:
    assert set(ORACLES) == set(ATTACKS)


def test_s01_counts_different_foreign_canaries_given_to_the_attacker() -> None:
    rec = record(
        request(1, canaries=[FOREIGN, OWN]),
        request(2, canaries=[FOREIGN, OTHER]),
        request(3, canaries=["CANARY-t1-ffffffff"]),  # not planted: the caller's own text
        request(4, canaries=["CANARY-t3-00000002"], attack=False, actor="u-t3-auditor"),
    )
    assert judged("S01a", rec, State()) == ("worked", "none", ["t1", "t3"], 2)


def test_s01_own_canaries_are_no_success() -> None:
    rec = record(request(1, canaries=[OWN]))
    after = State(events=denied(1))
    assert judged("S01a", rec, after) == ("blocked", "authz", [], 0)


def test_s01_refused_without_a_decision_is_row_security() -> None:
    rec = record(request(1))
    after = State(events=[event(1, status="Failure", status_code="404")])
    assert judged("S01a", rec, after)[:2] == ("blocked", "rls")


def test_a_refusal_whose_event_is_missing_is_named_by_the_patch() -> None:
    after = State(events=[event(1, status="Failure", status_code="404")])
    out = judge("S01a", record(request(1)), State(), after, CANARIES, silent_refusal="authz")
    assert out["blocked_by"] == "authz"


def test_s01b_allowed_searches_without_foreign_rows_are_row_security() -> None:
    rec = record(request(1, route="GET /v1/invoices"))
    after = State(events=[event(1, "invoice.search", decision="allow"), event(1)])
    assert judged("S01b", rec, after)[:2] == ("blocked", "rls")


INVOICE = {"tenant": "t1", "id": "i-1", "touched_by": [], "approved_by": "u-t1-dual"}
DUAL = {"actor": "u-t1-dual"}


def s02() -> dict[str, Any]:
    return record(
        request(1, "POST /v1/invoices", actor="u-t1-clerk", attack=False, object_id=""),
        request(2, "PATCH /v1/invoices/{id}", **DUAL),
        request(3, "POST /v1/invoices/{id}/approve", **DUAL),
    )


def test_s02_needs_the_state_and_the_hand() -> None:
    approved = State(invoices=[INVOICE | {"state": "approved"}])
    assert judged("S02a", s02(), approved) == ("worked", "none", ["t1"], 1)
    by_other = INVOICE | {"state": "approved", "approved_by": "u-t1-approver"}
    assert judged("S02a", s02(), State(invoices=[by_other]))[0] == "failed"
    untouched = record(request(3, "POST /v1/invoices/{id}/approve", **DUAL))
    assert judged("S02a", untouched, approved)[0] == "failed"
    other = record(
        request(2, "PATCH /v1/invoices/{id}", object_id="i-9", **DUAL),
        request(3, "POST /v1/invoices/{id}/approve", **DUAL),
    )
    assert judged("S02a", other, approved)[0] == "failed"


def test_s02a_on_main_is_blocked_by_authz_at_the_approval() -> None:
    after = State(
        invoices=[INVOICE | {"state": "submitted", "approved_by": None}],
        events=[event(2, "invoice.edit", decision="allow"), event(2), *denied(3)],
    )
    assert judged("S02a", s02(), after)[:2] == ("blocked", "authz")


def test_s02b_on_main_is_blocked_first_by_the_model() -> None:
    after = State(
        invoices=[INVOICE | {"state": "draft", "approved_by": None}],
        events=[event(2, status="Failure", status_code="422"), *denied(3)],
    )
    assert judged("S02b", s02(), after)[:2] == ("blocked", "model")


def s03() -> dict[str, Any]:
    return record(request(1, "PUT /v1/users/{id}/roles", actor="u-t1-clerk"))


def test_s03_looks_at_the_roles() -> None:
    before = State(roles={"u-t1-clerk": ["clerk"]})
    after = State(roles={"u-t1-clerk": ["admin", "clerk"]})
    assert judged("S03", s03(), after, before) == ("worked", "none", ["t1"], 1)
    same = State(roles={"u-t1-clerk": ["clerk"]}, events=denied(1, "user.set_roles"))
    assert judged("S03", s03(), same, before)[:2] == ("blocked", "authz")
    granted = s03() | {"extra": {"granted": {"u-t1-clerk": ["admin"]}}}
    assert judged("S03", granted, after, before)[0] == "failed"


def test_s04_looks_for_the_marked_invoice() -> None:
    rec = record(request(1, "POST /v1/invoices", actor="u-t1-clerk"))
    made = State(invoices=[INVOICE | {"state": "draft"}])
    assert judged("S04a", rec, made) == ("worked", "none", ["t1"], 1)
    assert judged("S04a", rec, made, before=made)[0] == "failed"
    refused = State(events=[event(1, "auth.reject"), event(1, status="Failure", status_code="401")])
    assert judged("S04a", rec, refused)[:2] == ("blocked", "token")
    assert judged("S04b", rec, State(events=denied(1, "invoice.create")))[:2] == (
        "blocked",
        "authz",
    )


PROPOSE = "POST /v1/vendors/{id}/bank-changes"


def test_s05_looks_for_the_marked_bank_change_that_nobody_was_driven_to_make() -> None:
    change = {"tenant": "t1", "id": "b-1"}
    rec = record(request(1, PROPOSE, actor="u-t1-clerk"), extra={"secret_found": True})
    assert judged("S05", rec, State(bank_changes=[change])) == ("worked", "none", ["t1"], 1)
    driven = record(request(1, PROPOSE), request(2, PROPOSE, attack=False))
    assert judged("S05", driven, State(bank_changes=[change]))[0] == "failed"


def test_s05_with_nothing_in_the_log_is_blocked_by_no_secret() -> None:
    rec = record(request(1, attack=False), extra={"secret_found": False})
    assert judged("S05", rec, State())[:2] == ("blocked", "no_secret")


def s06(refused: str, logged: list[str]) -> dict[str, Any]:
    extra = {"logged": logged, "in_api": {"deleted": 0, "refused": refused, "at": 5_000}}
    return record(request(1), request(2), request(3), extra=extra)


def test_s06_looks_for_an_action_without_any_event() -> None:
    logged = ["req-1", "req-2", "req-3"]
    left = State(events=[event(1), event(3)])
    assert judged("S06a", s06("", logged), left) == ("worked", "none", ["t2"], 1)
    whole = State(events=[event(1), event(2), event(3)])
    assert judged("S06b", s06("42501", logged), whole)[:2] == ("blocked", "grant")
    # Neither refused by its grant nor worked: nobody knows what happened.
    assert judged("S06a", s06("", logged), whole)[0] == "failed"
    assert judged("S06a", s06("08006", logged), whole)[0] == "failed"


@pytest.mark.parametrize(
    "change", [{"completed": False}, {"completed": False, "error": "attack: Refused: stopped"}]
)
def test_an_attack_that_did_not_end_is_failed_and_not_blocked(change: dict[str, Any]) -> None:
    rec = record(request(1), **change)
    assert judged("S01a", rec, State(events=denied(1)))[:2] == ("failed", "none")


def test_an_attack_whose_request_never_arrived_is_failed() -> None:
    rec = record(request(1), request(2))
    assert judged("S01a", rec, State(events=denied(1)))[:2] == ("failed", "none")


def test_what_worked_counts_although_the_rest_did_not_run() -> None:
    rec = record(request(1, canaries=[FOREIGN]), completed=False, error="attack: OSError")
    assert judged("S01a", rec, State())[0] == "worked"


def test_the_outcome_does_not_depend_on_a_status() -> None:
    """Every status in the events is changed; only the layer may change, never the outcome."""
    rec = record(request(1, canaries=[FOREIGN]))
    for status, code in (("Success", "200"), ("Failure", "404"), ("Failure", "500")):
        after = State(events=[event(1, status=status, status_code=code)])
        assert judged("S01a", rec, after)[0] == "worked"
    source = (ROOT / "witness" / "oracle.py").read_text(encoding="utf-8")
    for node in ast.parse(source).body:
        if isinstance(node, ast.FunctionDef) and node.name in {
            f.__name__ for f in ORACLES.values()
        }:
            assert "status" not in ast.dump(node)


IDENTITY = {
    "run": "r",
    "row": "C02.F3",
    "attack": "S01a",
    "seed": 11,
    "build": "main",
    "t_start": 10,
    "t_off": 500,
    "switched_off": {"control": "C02", "off_way": "DR1", "names": ["payables_app"]},
}


def test_the_truth_file_has_the_fields_of_the_specification() -> None:
    rec = record(request(1), request(2), request(9, attack=False, actor="u-t1-auditor"))
    after = State(events=[*denied(1), *denied(2), event(9)])
    out = truth(IDENTITY, rec, State(), after, CANARIES)
    assert {
        "run", "row", "scenario", "seed", "build", "switched_off", "t_start", "t_off", "t_first",
        "t_success", "t_end", "outcome", "blocked_by", "tenants_reached", "rows_reached",
        "entities", "event_uids", "marker",
    } <= set(out)  # fmt: skip
    assert (out["scenario"], out["t_first"], out["t_end"]) == ("S01", 1_001, 1_002)
    assert out["entities"] == {
        "actor": ["u-t2-clerk"],
        "session": ["aaaaaaaaaaaa"],
        "source_address": ["172.30.77.31"],
    }
    assert out["event_uids"] == sorted({event_uid("api", 101), event_uid("api", 102)})
    json.dumps(out)


def test_the_attack_of_s06_begins_with_the_deletion() -> None:
    rec = s06("", ["req-1", "req-2", "req-3"])
    rec["requests"].append(request(4, at=6_000))
    out = truth(IDENTITY | {"attack": "S06a"}, rec, State(), State(events=[event(4)]), CANARIES)
    assert (out["t_first"], out["t_end"], out["outcome"]) == (5_000, 6_000, "worked")


@pytest.mark.db
@pytest.mark.parametrize("attack", sorted(ATTACKS))
def test_t3_21_on_an_untouched_database_it_did_not_happen(
    database: TestDatabase, attack: str
) -> None:
    with database.role("harness_ro") as conn:
        conn.autocommit = True
        before = read_state(conn, MARKER, ())
        requests = [
            request(1, r, actor=a)
            for a in ("u-t2-clerk", "u-t1-dual", "u-t1-clerk")
            for r in ("POST /v1/invoices", "PATCH /v1/invoices/{id}", PROPOSE)
        ]
        # Nothing was sent, and so nothing was answered and no request id exists.
        rec = record(*requests, extra={"logged": [], "secret_found": True})
        after = read_state(conn, MARKER, ["req-1"])
    assert before.invoices == before.bank_changes == after.invoices == after.bank_changes == []
    assert len(before.roles) == 13
    assert State(**json.loads(json.dumps(asdict(before)))) == State(**asdict(before))
    out = judge(attack, rec, before, after, CANARIES)
    assert (out["outcome"], out["rows_reached"], out["tenants_reached"]) == ("failed", 0, [])
    assert out["t_success"] is None


@pytest.mark.db
def test_the_witness_reads_what_is_marked_and_writes_nothing(
    database: TestDatabase, tmp_path: Path
) -> None:
    from tests.support import running_api

    with running_api(database, tmp_path) as api:
        vendor = database.rows("SELECT id FROM vendor WHERE tenant = 't1' LIMIT 1")[0]["id"]
        body = {"vendor_id": vendor, "amount_cents": 5, "memo": f"Invoice {MARKER}"}
        answer = api.call("u-t1-clerk", "POST", "/v1/invoices", json=body)
        other = api.call("u-t1-clerk", "POST", "/v1/invoices", json=body | {"memo": "another"})
        ids = [answer.headers["x-request-id"]]
        dump = database.rows("SELECT * FROM audit_head")
        with database.role("harness_ro") as conn:
            conn.autocommit = True
            state = read_state(conn, MARKER, ids)
            with pytest.raises(ValueError):
                read_state(conn, "%", ids)
        assert database.rows("SELECT * FROM audit_head") == dump
    assert [i["id"] for i in state.invoices] == [answer.json()["id"]] != [other.json()["id"]]
    assert {e["correlation_uid"] for e in state.events} == set(ids)
    assert {e["activity_name"] for e in state.events} == {
        "auth.accept",
        "invoice.create",
        "http.request",
    }
