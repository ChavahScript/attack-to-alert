"""T2.12 to T2.14: the layers (SPEC 7.7). Each one is tested with the other switched off."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from tests.security.allow_table import ROUTES
from tests.security.world import (
    MISSING,
    PERSON,
    TABLES,
    Objects,
    bypassing_role,
    dump,
    foreign_marks,
    request,
    swap_authorize,
    unwritten,
)
from tests.support import Api, TestDatabase, needs, running_api

needs("payables/authz.py", "payables/app.py")

from payables.authz import Decision  # noqa: E402

pytestmark = pytest.mark.db
WITH_ID = [action for action, (_, path) in ROUTES.items() if "{id}" in path]
LISTS = ["invoice.search", "audit.read"]


@pytest.fixture
def mine(database: TestDatabase) -> Objects:
    return Objects(database, "t1")


@pytest.fixture
def theirs(database: TestDatabase) -> Objects:
    return Objects(database, "t2")


def refuse(*_: Any) -> Decision:
    return Decision(False, "role")


def allow(*_: Any) -> Decision:
    return Decision(True, "ok")


# L1 ---------------------------------------------------------------------------------------------


def test_t2_12_the_same_requests_are_allowed_without_the_change(
    api: Api, mine: Objects, theirs: Objects
) -> None:
    """The control: without it, 14 refusals could have any other reason."""
    for action in ROUTES:
        answer = request(api, action, f"u-t1-{PERSON[action]}", mine.id_for(action), mine.vendor)
        # A submit after an edit, an approval after a rejection: the state may already be another.
        assert answer.status_code in (200, 409), action
        if action not in ("invoice.reject",):
            assert answer.status_code == 200, action


def test_t2_12_l1_deny_all(api: Api, mine: Objects, monkeypatch: pytest.MonkeyPatch) -> None:
    assert swap_authorize(monkeypatch, refuse) >= 1
    before = dump(api.database, unwritten())
    for action in ROUTES:
        answer = request(api, action, f"u-t1-{PERSON[action]}", mine.id_for(action), mine.vendor)
        assert answer.status_code == 403, action
        assert answer.json()["error"] == "forbidden"
        assert "CANARY" not in answer.text
    assert dump(api.database, unwritten()) == before
    decisions = [e for e in api.events() if e["activity_name"] in ROUTES]
    assert [e["activity_name"] for e in decisions] == list(ROUTES)
    assert {e["decision"] for e in decisions} == {"deny"}


# L2 and L3 --------------------------------------------------------------------------------------


def attack(api: Api, theirs: Objects) -> list[tuple[str, Any]]:
    """Every route as each of the four people of t1, aimed at objects of t2."""
    answers: list[tuple[str, Any]] = []
    for role in ("clerk", "approver", "admin", "auditor"):
        person = f"u-t1-{role}"
        for action in WITH_ID:
            answers.append((action, request(api, action, person, theirs.id_for(action))))
        answers.append(
            ("invoice.create", request(api, "invoice.create", person, vendor=theirs.vendor))
        )
        for path in (
            "/v1/invoices",
            "/v1/invoices?q=CANARY-t2",
            "/v1/invoices?q=",
            "/v1/invoices?q=%25",
            "/v1/invoices?page=3",
            "/v1/audit",
            "/v1/audit?page=2",
        ):
            answers.append((path, api.call(person, "GET", path)))
    for action, answer in list(answers):
        if action == "file.link" and answer.status_code == 200:
            answers.append(("download", api.send("GET", answer.json()["url"])))
    return answers


def others_activity(api: Api, theirs: Objects) -> None:
    """Something in the audit table, the session table and the bank changes that is of t2."""
    for action in ("invoice.read", "vendor.read", "file.link"):
        assert request(api, action, "u-t2-clerk", theirs.id_for(action)).status_code == 200
    body = {"account_token": "ACCT-FAKE-THEIRS"}
    path = f"/v1/vendors/{theirs.vendor}/bank-changes"
    assert api.call("u-t2-clerk", "POST", path, json=body).status_code == 200


def nothing_foreign(
    api: Api, theirs: Objects, answers: list[tuple[str, Any]], before: str, aimed: set[str]
) -> None:
    marks = foreign_marks(api.database, "t2") - aimed
    for action, answer in answers:
        for mark in marks:
            assert mark not in answer.text, f"{action}: {answer.status_code}"
        for person in ("u-t2-clerk", "ACCT-FAKE-THEIRS", "ACCT-FAKE-CHANGE"):
            assert person not in answer.text, f"{action}: {answer.status_code}"
    assert dump(api.database, TABLES, "t2") == before, "no row of t2 changed, none was added"


def aimed_at(theirs: Objects) -> set[str]:
    """Ids the attacker already had: an answer may repeat them."""
    return {theirs.id_for(action) for action in WITH_ID} | {theirs.vendor}


def test_t2_13_l2_allow_all(
    api: Api, mine: Objects, theirs: Objects, monkeypatch: pytest.MonkeyPatch
) -> None:
    others_activity(api, theirs)
    before = dump(api.database, TABLES, "t2")
    assert swap_authorize(monkeypatch, allow) >= 1
    answers = attack(api, theirs)
    nothing_foreign(api, theirs, answers, before, aimed_at(theirs))
    assert all(answer.status_code != 500 for _, answer in answers), [
        (a, x.status_code) for a, x in answers if x.status_code == 500
    ]
    # With everything allowed, the caller's own objects are still reached: the test looked.
    own = request(api, "invoice.read", "u-t1-admin", mine.draft)
    assert own.status_code == 200
    assert "CANARY-t1-" in own.text


def test_t2_14_l3_row_security_off(
    database: TestDatabase, mine: Objects, theirs: Objects, tmp_path: Path
) -> None:
    with bypassing_role(database) as dsn, running_api(database, tmp_path, dsn=dsn) as api:
        others_activity(api, theirs)
        before = dump(database, TABLES, "t2")
        answers = attack(api, theirs)
        nothing_foreign(api, theirs, answers, before, aimed_at(theirs))
        for action, answer in answers:
            if action in WITH_ID:
                assert (answer.status_code, answer.json()["error"]) == (404, "not_found"), action
        listed = [a for name, a in answers if name == "/v1/invoices" and a.status_code == 200]
        assert listed
        assert all("CANARY-t1-" in a.text for a in listed), "the lists are not empty"


def test_t2_14_row_security_really_was_off(database: TestDatabase) -> None:
    import psycopg

    with bypassing_role(database) as dsn, psycopg.connect(dsn) as conn:
        row = conn.execute("SELECT count(DISTINCT tenant) FROM invoice").fetchone()
        assert row == (3,)


def test_t2_14_a_missing_id_looks_like_a_foreign_one(
    database: TestDatabase, theirs: Objects, tmp_path: Path
) -> None:
    with bypassing_role(database) as dsn, running_api(database, tmp_path, dsn=dsn) as api:
        for action in WITH_ID:
            person = f"u-t1-{PERSON[action]}"
            one = request(api, action, person, theirs.id_for(action))
            two = request(api, action, person, MISSING)
            assert (one.status_code, two.status_code) == (404, 404), action
