"""T2.16: two approvers and one editor at the same time (SPEC 5.6)."""

from __future__ import annotations

import threading
from collections import Counter
from typing import Any

import pytest

from tests.security.allow_table import ROUTES
from tests.support import Api, needs

needs("payables/app.py", "payables/authz.py")

pytestmark = [pytest.mark.db, pytest.mark.needs_authz]
ROUNDS = 200


def at_once(api: Api, steps: list[tuple[str, str, str, Any]]) -> list[Any]:
    tokens = [api.token(person) for person, *_ in steps]
    start = threading.Barrier(len(steps))
    answers: list[Any] = [None] * len(steps)

    def send(index: int) -> None:
        _, method, path, body = steps[index]
        start.wait()
        answers[index] = api.send(method, path, tokens[index], json=body)

    threads = [threading.Thread(target=send, args=(i,)) for i in range(len(steps))]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    return answers


def fresh(api: Api, state: str, touched: list[str], count: int) -> list[str]:
    ids = [f"race-{state}-{n}" for n in range(count)]
    with api.database.admin() as conn:
        for key in ids:
            conn.execute(
                "INSERT INTO invoice (tenant, id, vendor_id, amount_cents, memo, state, touched_by)"
                " SELECT 't1', %s, id, 1, 'm', %s, %s FROM vendor WHERE tenant = 't1' LIMIT 1",
                (key, state, touched),
            )
    return ids


def decisions(api: Api) -> dict[str, list[dict[str, Any]]]:
    found: dict[str, list[dict[str, Any]]] = {}
    for event in api.events():
        if event["activity_name"] in ROUTES:
            found.setdefault(event["correlation_uid"], []).append(event)
    return found


def test_t2_16_two_approvers_and_one_editor(api: Api) -> None:
    ids = fresh(api, "submitted", ["u-t1-clerk"], ROUNDS)
    sent = []
    for key in ids:
        path = f"/v1/invoices/{key}"
        steps = [
            ("u-t1-approver", "POST", f"{path}/approve", None),
            ("u-t1-dual", "POST", f"{path}/approve", None),
            ("u-t1-clerk", "PATCH", path, {"memo": "edited"}),
        ]
        sent.append((key, at_once(api, steps)))
    rows = {r["id"]: r for r in api.database.rows("SELECT * FROM invoice WHERE id LIKE 'race-%%'")}
    by_request = decisions(api)
    for key, answers in sent:
        codes = [a.status_code for a in answers]
        assert Counter(codes[:2]) == {200: 1, 409: 1}, codes
        assert codes[2] == 409
        row = rows[key]
        winner = ("u-t1-approver", "u-t1-dual")[codes.index(200)]
        assert (row["state"], row["approved_by"]) == ("approved", winner)
        assert row["approved_by"] not in row["touched_by"]
        assert row["memo"] == "m"
        for answer in answers:
            events = by_request[answer.headers["x-request-id"]]
            assert len(events) == 1
            if answer.status_code == 200:
                assert (events[0]["decision"], events[0]["status_code"]) == ("allow", "200")
            else:
                found = (events[0]["decision"], events[0]["status_detail"])
                assert found == ("deny", "state")
                assert events[0]["status_code"] == "409"


def test_t2_16_maker_and_checker_at_the_same_time(api: Api) -> None:
    """Edit, submit and approve of one draft together: in no order is the maker the checker."""
    ids = fresh(api, "draft", ["u-t1-clerk"], 100)
    approved = 0
    for key in ids:
        path = f"/v1/invoices/{key}"
        steps = [
            ("u-t1-dual", "PATCH", path, {"memo": "edited"}),
            ("u-t1-clerk", "POST", f"{path}/submit", None),
            ("u-t1-dual", "POST", f"{path}/approve", None),
            ("u-t1-approver", "POST", f"{path}/approve", None),
        ]
        edit, submit, by_dual, by_approver = at_once(api, steps)
        row = api.database.rows("SELECT * FROM invoice WHERE id = %s", (key,))[0]
        assert row["approved_by"] not in row["touched_by"]
        assert [by_dual.status_code, by_approver.status_code].count(200) == (
            row["state"] == "approved"
        )
        assert ("u-t1-dual" in row["touched_by"]) == (edit.status_code == 200)
        assert (row["memo"] == "edited") == (edit.status_code == 200)
        assert (row["state"] != "draft") == (submit.status_code == 200)
        for answer in (edit, submit, by_dual, by_approver):
            assert answer.status_code in (200, 403, 409)
        approved += row["state"] == "approved"
    lost = [e for e in decisions(api).values() if len(e) != 1]
    assert lost == []


def test_t2_16_two_editors_keep_both_names(api: Api) -> None:
    ids = fresh(api, "draft", ["u-t1-auditor"], 60)
    for key in ids:
        path = f"/v1/invoices/{key}"
        steps = [
            ("u-t1-dual", "PATCH", path, {"memo": "by dual"}),
            ("u-t1-clerk", "PATCH", path, {"memo": "by clerk"}),
        ]
        answers = at_once(api, steps)
        row = api.database.rows("SELECT * FROM invoice WHERE id = %s", (key,))[0]
        for answer, name in zip(answers, ("u-t1-dual", "u-t1-clerk"), strict=True):
            assert answer.status_code in (200, 409)
            assert (name in row["touched_by"]) == (answer.status_code == 200)
        assert any(a.status_code == 200 for a in answers)


def test_t2_16_two_approvers_of_one_bank_change(api: Api) -> None:
    with api.database.admin() as conn:
        for number in range(60):
            conn.execute(
                "INSERT INTO bank_change (tenant, id, vendor_id, account_token, state, touched_by)"
                " SELECT 't1', %s, id, 'ACCT-FAKE-X', 'proposed', '{u-t1-clerk}'"
                " FROM vendor WHERE tenant = 't1' LIMIT 1",
                (f"race-{number}",),
            )
    for number in range(60):
        path = f"/v1/bank-changes/race-{number}/approve"
        steps = [(p, "POST", path, None) for p in ("u-t1-approver", "u-t1-dual")]
        codes = [a.status_code for a in at_once(api, steps)]
        assert sorted(codes) == [200, 409]
    for events in decisions(api).values():
        assert len(events) == 1
        if events[0]["decision"] == "deny":
            assert events[0]["status_detail"] == "state"
