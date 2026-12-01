"""T1.18, T1.20, T1.21: the events of a request (SPEC 5.6, 9.1, 9.2, 9.5)."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import psycopg
import pytest

from tests.security.allow_table import ROUTES, TABLE
from tests.security.world import MISSING, PERSON, Objects, dump, request, unwritten
from tests.support import Api, TestDatabase, needs, running_api

needs("payables/app.py", "payables/authz.py")

pytestmark = [pytest.mark.db, pytest.mark.needs_authz]
WITH_ID = [action for action, (_, path) in ROUTES.items() if "{id}" in path]
WRITING = [action for action, (method, _) in ROUTES.items() if method != "GET"]
# SPEC 9.1 without `uid` and `logged_time`, which the collector adds.
TEXT = [
    "log_name",
    "activity_name",
    "status",
    "status_code",
    "status_detail",
    "actor_uid",
    "actor_type",
    "actor_tenant_uid",
    "session_uid",
    "src_ip",
    "client",
    "resource_type",
    "resource_uid",
    "resource_tenant_uid",
    "correlation_uid",
]
INTEGER = ["sequence", "time", "class_uid", "count"]
KEYS = {*TEXT, *INTEGER, "decision", "actor_roles", "unmapped"}
CLASS = {"http.request": 4002, "auth.accept": 3002, "auth.reject": 3002, "session.revoked": 3002}


@pytest.fixture
def mine(database: TestDatabase) -> Objects:
    return Objects(database, "t1")


@pytest.fixture
def theirs(database: TestDatabase) -> Objects:
    return Objects(database, "t2")


def well_formed(event: dict[str, Any]) -> None:
    assert event.keys() == KEYS
    assert len(KEYS) + 2 == 24
    for key in TEXT:
        assert type(event[key]) is str, key
    for key in INTEGER:
        assert type(event[key]) is int, key
    assert event["decision"] in ("allow", "deny", None)
    assert event["status"] in ("Success", "Failure")
    assert event["actor_type"] in ("User", "Agent", "Service", "Unknown")
    assert type(event["actor_roles"]) is list
    assert all(type(r) is str for r in event["actor_roles"])
    assert type(event["unmapped"]) is dict
    for key in ("session_uid", "client"):
        assert re.fullmatch(r"([0-9a-f]{12})?", event[key]), key
    assert event["log_name"] == "api"
    assert event["class_uid"] == CLASS.get(event["activity_name"], 6003)


def of_request(api: Api, answer: Any) -> dict[str, list[dict[str, Any]]]:
    """The events of one request by kind: decision, http, other."""
    found: dict[str, list[dict[str, Any]]] = {"decision": [], "http": [], "other": []}
    for event in api.events():
        if event["correlation_uid"] != answer.headers["x-request-id"]:
            continue
        well_formed(event)
        name = event["activity_name"]
        kind = "decision" if name in ROUTES else "http" if name == "http.request" else "other"
        found[kind].append(event)
    return found


def check(api: Api, action: str, person: str, answer: Any, allowed: bool) -> dict[str, Any]:
    events = of_request(api, answer)
    assert len(events["decision"]) == 1, action
    assert len(events["http"]) == 1, action
    decision, http = events["decision"][0], events["http"][0]
    assert decision["sequence"] < http["sequence"]
    assert decision["time"] <= http["time"], "the decision is never later"
    status = str(answer.status_code)
    for event in (decision, http):
        assert event["status_code"] == status
        assert event["status"] == ("Success" if answer.status_code < 400 else "Failure")
        assert event["actor_uid"] == person
        assert event["actor_type"] == "User"
        assert event["actor_tenant_uid"] == person.split("-")[1]
        assert event["src_ip"] == "192.0.2.10"
        assert event["client"] == "1bf3182418f4", "the vector of SPEC 9.3"
        assert event["session_uid"]
    assert decision["activity_name"] == action
    assert decision["decision"] == ("allow" if allowed else "deny")
    assert decision["resource_type"] == TABLE[action].kind
    assert http["decision"] is None
    method, path = ROUTES[action]
    assert http["unmapped"]["route"] == f"{method} {path}"
    assert http["unmapped"]["protected"] is True
    if "{id}" in path:
        assert http["resource_uid"] == decision["resource_uid"]
    accepted = [e for e in events["other"] if e["activity_name"] == "auth.accept"]
    assert len(accepted) == 1
    assert accepted[0]["unmapped"]["token_audience"] == "payables-api"
    assert accepted[0]["unmapped"]["token_client"] == "payables-web"
    return decision


@pytest.mark.parametrize("action", list(ROUTES))
def test_t1_18_allowed(api: Api, mine: Objects, action: str) -> None:
    person = f"u-t1-{PERSON[action]}"
    answer = request(api, action, person, mine.id_for(action), mine.vendor)
    assert answer.status_code == 200
    decision = check(api, action, person, answer, True)
    assert decision["resource_tenant_uid"] == "t1"
    assert decision["actor_roles"] == [PERSON[action]]
    if action in WITH_ID:
        assert decision["resource_uid"] == mine.id_for(action)
    if action == "invoice.create":
        assert decision["resource_uid"] == answer.json()["id"], "the id was drawn before the check"
    if action in ("invoice.search", "audit.read"):
        assert decision["count"] == len(answer.json()["items"])
        assert decision["resource_uid"] == "t1"


@pytest.mark.parametrize("action", list(ROUTES))
def test_t1_18_refused_by_role(api: Api, mine: Objects, action: str) -> None:
    person = "u-t1-admin" if PERSON[action] != "admin" else "u-t1-clerk"
    answer = request(api, action, person, mine.id_for(action), mine.vendor)
    assert answer.status_code == 403
    decision = check(api, action, person, answer, False)
    assert decision["status_detail"] == "role"
    assert decision["resource_tenant_uid"] == "t1"
    assert decision["count"] == 0


@pytest.mark.parametrize("action", WITH_ID)
def test_t1_18_refused_foreign_names_the_owner(api: Api, theirs: Objects, action: str) -> None:
    person = f"u-t1-{PERSON[action]}"
    answer = request(api, action, person, theirs.id_for(action))
    assert answer.status_code == 404
    decision = check(api, action, person, answer, False)
    assert decision["status_detail"] == "other_tenant"
    assert decision["actor_tenant_uid"] == "t1"
    assert decision["resource_tenant_uid"] == "t2"
    assert decision["resource_uid"] == theirs.id_for(action)


@pytest.mark.parametrize("action", WITH_ID)
def test_t1_18_refused_missing_has_no_owner(api: Api, action: str) -> None:
    person = f"u-t1-{PERSON[action]}"
    answer = request(api, action, person, MISSING)
    assert answer.status_code == 404
    decision = check(api, action, person, answer, False)
    assert decision["status_detail"] == "other_tenant"
    assert decision["resource_tenant_uid"] == "-"


@pytest.mark.parametrize("action", list(ROUTES))
def test_t1_18_revoked_session_is_decided_too(
    api: Api, mine: Objects, theirs: Objects, action: str
) -> None:
    person = f"u-t1-{PERSON[action]}"
    with api.database.admin() as conn:
        conn.execute("UPDATE app_user SET sessions_valid_after = 9999999999")
    for target in (mine.id_for(action), theirs.id_for(action), MISSING):
        answer = request(api, action, person, target, mine.vendor)
        assert answer.status_code == 401
        events = of_request(api, answer)
        assert [e["status_detail"] for e in events["decision"]] == ["session_revoked"]
        assert events["decision"][0]["decision"] == "deny"
        assert len(events["http"]) == 1


@pytest.mark.parametrize(
    ("action", "person", "mfa", "state", "reason", "status"),
    [
        ("invoice.approve", "u-t1-approver", True, "draft", "state", 409),
        ("invoice.approve", "u-t1-approver", False, "submitted", "mfa_required", 403),
        ("user.set_roles", "u-t1-admin", True, "", "self_role_change", 403),
    ],
)
def test_t1_18_other_reasons(
    api: Api, mine: Objects, action: str, person: str, mfa: bool, state: str, reason: str,
    status: int,
) -> None:  # fmt: skip
    target = {"draft": mine.draft, "submitted": mine.submitted, "": "u-t1-admin"}[state]
    answer = request(api, action, person, target, mfa=mfa)
    assert answer.status_code == status
    assert check(api, action, person, answer, False)["status_detail"] == reason


def test_t1_18_separation_of_duties(api: Api, mine: Objects) -> None:
    request(api, "invoice.submit", "u-t1-dual", mine.draft)
    answer = request(api, "invoice.approve", "u-t1-dual", mine.draft)
    assert answer.status_code == 403
    decision = check(api, "invoice.approve", "u-t1-dual", answer, False)
    assert decision["status_detail"] == "separation_of_duties"
    assert sorted(decision["actor_roles"]) == ["approver", "clerk"]


def test_t1_18_a_rejected_token(api: Api, mine: Objects) -> None:
    cases = {
        "malformed": "x.y.z",
        "audience": api.token("u-t1-clerk", audience="reports-api"),
        "client": api.token("u-t1-clerk", client="reports-web"),
        "lifetime": api.token("u-t1-clerk", life=901),
        "too_large": "x" * 9000,
    }
    for reason, token in cases.items():
        answer = api.send("GET", f"/v1/invoices/{mine.draft}", token)
        assert answer.status_code == 401
        events = of_request(api, answer)
        assert events["decision"] == []
        rejected = [e for e in events["other"] if e["activity_name"] == "auth.reject"]
        assert [e["status_detail"] for e in rejected] == [reason]
        event = rejected[0]
        assert (event["status"], event["actor_tenant_uid"]) == ("Failure", "-")
        known = reason in ("audience", "client", "lifetime")
        assert ("token_audience" in event["unmapped"]) is known, "only after the signature"
        if reason == "audience":
            assert event["unmapped"]["token_audience"] == "reports-api"
        if reason == "client":
            assert event["unmapped"]["token_client"] == "reports-web"
        assert [e["unmapped"]["protected"] for e in events["http"]] == [True]


def test_t1_18_the_public_routes_are_not_protected(api: Api) -> None:
    for path in ("/healthz", "/nothing"):
        answer = api.send("GET", path)
        events = of_request(api, answer)
        assert [e["unmapped"]["protected"] for e in events["http"]] == [False]
        assert events["decision"] == events["other"] == []


def test_t1_18_the_servers_own_request_id(api: Api, mine: Objects) -> None:
    answer = api.call(
        "u-t1-clerk",
        "GET",
        f"/v1/invoices/{mine.draft}",
        headers={"X-Request-Id": "req-planted", "X-Forwarded-For": "203.0.113.9",
                 "Forwarded": "for=203.0.113.9", "X-Real-Ip": "203.0.113.9"},
    )  # fmt: skip
    decision = check(api, "invoice.read", "u-t1-clerk", answer, True)
    text = json.dumps(api.events())
    assert "req-planted" not in text
    assert "203.0.113.9" not in text
    assert decision["correlation_uid"] == answer.headers["x-request-id"]


def test_t1_18_stored_text_is_canonical_and_chained(api: Api, mine: Objects) -> None:
    import hashlib

    for action in ("invoice.search", "invoice.read", "invoice.create"):
        request(api, action, "u-t1-clerk", mine.draft, mine.vendor)
    api.send("GET", "/nothingé", headers={"User-Agent": "é ".encode()})
    rows = api.database.rows(
        "SELECT sequence, tenant, event::text AS text, prev_hash, hash FROM audit_event"
        " ORDER BY sequence"
    )
    previous = bytes(32)
    for number, row in enumerate(rows, start=1):
        event = json.loads(row["text"])
        well_formed(event)
        canonical = json.dumps(event, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        assert row["text"] == canonical
        assert row["sequence"] == event["sequence"] == number, "from 1 without gaps"
        assert row["prev_hash"] == previous.hex()
        previous = hashlib.sha256(previous + canonical.encode()).digest()
        assert row["hash"] == previous.hex()
    head = api.database.rows("SELECT sequence, hash FROM audit_head")
    assert head == [{"sequence": len(rows), "hash": previous.hex()}]


def test_t1_18_owner_of_a_list_comes_from_the_rows(
    database: TestDatabase, theirs: Objects, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An empty list names the caller's tenant (SPEC 5.6)."""
    with running_api(database, tmp_path) as api:
        answer = api.call("u-t1-clerk", "GET", "/v1/invoices?q=no-such-text")
        assert answer.json()["items"] == []
        decision = of_request(api, answer)["decision"][0]
        assert (decision["resource_tenant_uid"], decision["count"]) == ("t1", 0)


def test_t1_18_roles_are_those_at_the_start_of_the_request(api: Api) -> None:
    with api.database.admin() as conn:
        conn.execute("UPDATE app_user SET roles = '{auditor,clerk}' WHERE id = 'u-t1-clerk'")
    answer = api.call("u-t1-clerk", "GET", "/v1/invoices")
    events = of_request(api, answer)
    for event in (*events["decision"], *events["http"]):
        assert sorted(event["actor_roles"]) == ["auditor", "clerk"]


# T1.20 ------------------------------------------------------------------------------------------


def test_t1_20_ten_planted_secrets(
    api: Api, mine: Objects, tmp_path: Path, database: TestDatabase
) -> None:
    from collector.run import Collector
    from collector.sources import TableSource

    good = api.token("u-t1-clerk")
    expired = api.token("u-t1-clerk", life=-100)
    secrets = {
        "token": good,
        "expired token": expired,
        "not a token": "SECRET-bearer-0123456789",
        "cookie": "SECRET-cookie-0123456789",
        "api key header": "SECRET-apikey-0123456789",
        "basic password": "U0VDUkVULWJhc2ljLTAxMjM0NTY3ODk=",
        "account token, accepted": "ACCT-FAKE-SECRET-accepted",
        "account token, refused": "ACCT-FAKE-SECRET-refused",
        "account token, crash": "ACCT-FAKE-SECRET-crash",
        "mac, forged": "5ec2e7" * 10 + "abcd",
    }
    assert len(secrets) == 10
    propose = f"/v1/vendors/{mine.vendor}/bank-changes"

    def headers(**more: str) -> dict[str, str]:
        return {
            "Cookie": f"session={secrets['cookie']}",
            "X-Api-Key": secrets["api key header"],
            **more,
        }

    # Succeed.
    body = {"account_token": secrets["account token, accepted"]}
    assert api.send("POST", propose, good, json=body, headers=headers()).status_code == 200
    link = api.send("POST", f"/v1/files/{mine.file}/link", good, headers=headers())
    url = link.json()["url"]
    assert api.send("GET", url, headers=headers()).status_code == 200
    issued_mac = re.search(r"mac=([0-9a-f]{64})", url)
    assert issued_mac
    # Fail.
    for token in (expired, secrets["not a token"]):
        assert api.send("GET", "/v1/invoices", token, headers=headers()).status_code == 401
    basic = headers(Authorization=f"Basic {secrets['basic password']}")
    assert api.send("GET", "/v1/invoices", headers=basic).status_code == 401
    body = {"account_token": secrets["account token, refused"], "x": 1}
    assert api.send("POST", propose, good, json=body).status_code == 422
    body = {"account_token": secrets["account token, refused"]}
    assert api.call("u-t1-admin", "POST", propose, json=body).status_code == 403
    assert api.call("u-t2-clerk", "POST", propose, json=body).status_code == 404
    forged = url.replace(issued_mac[1], secrets["mac, forged"])
    assert api.send("GET", forged).status_code == 404
    wrong = api.send("GET", "/v1/nothing", good, headers=headers())
    assert wrong.status_code == 404
    # Crash.
    with database.admin() as conn:
        conn.execute("REVOKE INSERT ON bank_change FROM payables_app")
    body = {"account_token": secrets["account token, crash"]}
    crashed = api.send("POST", propose, good, json=body, headers=headers())
    assert crashed.status_code == 500
    assert set(crashed.json()) == {"error", "request_id"}

    table = TableSource(database.dsn("collector_ro"))
    Collector(
        {"api": table}, tmp_path / "t", tmp_path / "a", lambda *a, **k: None, lambda: 1
    ).poll()
    table.close()
    texts = {p: p.read_text() for p in tmp_path.rglob("*") if p.is_file()}
    assert len(texts) >= 2
    texts[Path("audit_event")] = json.dumps(api.events())
    for path, text in texts.items():
        for name, secret in {**secrets, "mac, issued": issued_mac[1]}.items():
            assert secret not in text, f"{name} in {path.name}"
        for part in good.split(".")[1:]:
            assert part not in text, f"a part of the token in {path.name}"


# T1.21 ------------------------------------------------------------------------------------------

FAIL = """
CREATE FUNCTION fail_decisions() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF new.event->>'activity_name' {which} THEN
        RAISE EXCEPTION 'no room for this event';
    END IF;
    RETURN new;
END $$;
CREATE TRIGGER fail_decisions BEFORE INSERT ON audit_event
    FOR EACH ROW EXECUTE FUNCTION fail_decisions();
"""


def break_events(database: TestDatabase, which: str) -> None:
    with database.admin() as conn:
        conn.execute(FAIL.format(which=which))


DECISIONS = "IN (" + ", ".join(f"'{action}'" for action in ROUTES) + ")"


@pytest.mark.parametrize("action", list(ROUTES))
def test_t1_21_no_event_no_change(api: Api, mine: Objects, action: str) -> None:
    break_events(api.database, DECISIONS)
    before = dump(api.database, unwritten())
    answer = request(api, action, f"u-t1-{PERSON[action]}", mine.id_for(action), mine.vendor)
    assert answer.status_code == 500
    assert "CANARY" not in answer.text
    assert dump(api.database, unwritten()) == before
    assert [e for e in api.events() if e["activity_name"] in ROUTES] == []


@pytest.mark.parametrize("action", list(ROUTES))
def test_t1_21_a_refusal_that_cannot_be_written(api: Api, mine: Objects, action: str) -> None:
    break_events(api.database, DECISIONS)
    person = "u-t1-admin" if PERSON[action] != "admin" else "u-t1-clerk"
    answer = request(api, action, person, mine.id_for(action), mine.vendor)
    assert answer.status_code == 500


@pytest.mark.parametrize("action", WRITING)
def test_t1_21_the_change_and_its_event_are_one_transaction(
    api: Api, mine: Objects, action: str
) -> None:
    """The other way round: the change fails, so there is no allow event for it."""
    table = {
        "file.link": "link_issue",
        "vendor.propose_bank_change": "bank_change",
        "vendor.approve_bank_change": "bank_change",
        "user.set_roles": "app_user",
        "user.revoke_sessions": "app_user",
    }.get(action, "invoice")
    with api.database.admin() as conn:
        conn.execute(
            f"CREATE FUNCTION no() RETURNS trigger LANGUAGE plpgsql AS $$"
            f" BEGIN RAISE EXCEPTION 'no change today'; END $$;"
            f" CREATE TRIGGER no BEFORE INSERT OR UPDATE ON {table}"
            f" FOR EACH ROW EXECUTE FUNCTION no()"
        )
    before = dump(api.database, unwritten())
    answer = request(api, action, f"u-t1-{PERSON[action]}", mine.id_for(action), mine.vendor)
    assert answer.status_code == 500
    assert dump(api.database, unwritten()) == before
    allowed = [e for e in api.events() if e["activity_name"] in ROUTES]
    assert [e for e in allowed if e["decision"] == "allow"] == []


def test_t1_21_the_request_event_fails(api: Api, mine: Objects) -> None:
    break_events(api.database, "= 'http.request'")
    answer = request(api, "invoice.submit", "u-t1-clerk", mine.draft)
    assert answer.status_code == 500
    rows = api.database.rows("SELECT state FROM invoice WHERE id = %s", (mine.draft,))
    assert rows == [{"state": "submitted"}], "the change stands"
    decisions = [e for e in api.events() if e["activity_name"] == "invoice.submit"]
    assert [e["decision"] for e in decisions] == ["allow"], "and the decision is its record"


def test_t1_21_the_accept_event_fails(api: Api, mine: Objects) -> None:
    break_events(api.database, "= 'auth.accept'")
    before = dump(api.database, unwritten())
    answer = request(api, "invoice.submit", "u-t1-clerk", mine.draft)
    assert answer.status_code == 500
    assert dump(api.database, unwritten()) == before


def test_t1_21_the_trigger_really_fails(database: TestDatabase) -> None:
    break_events(database, "= 'heartbeat'")
    with database.admin() as conn, pytest.raises(psycopg.errors.RaiseException):
        conn.execute(
            "INSERT INTO audit_event VALUES ('t1', 1, %s, 'p', 'h')",
            ('{"activity_name": "heartbeat"}',),
        )
