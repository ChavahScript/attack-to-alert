"""T3.01 to T3.15: what must hold on `main`, and dies on one planted weakness (SPEC 8.2).

Each test asks for an effect: rows, roles, states, events and files. An HTTP status is looked at
only where the rule itself is about the answer. Everything runs in process on a database of its own;
nothing listens. `tools/kill_matrix.py` runs this file on each patched copy.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

import psycopg
import pytest

from tests.support import Api, TestDatabase, needs, running_api

needs("payables/routes.py", "payables/authz.py", "respond/contain.py")

pytestmark = pytest.mark.db

CANARY = re.compile(r"CANARY-(t[123])-[0-9a-f]{8}")
TENANT_TABLES = (
    "app_user",
    "vendor",
    "invoice",
    "attachment",
    "bank_change",
    "link_issue",
    "session_seen",
    "audit_event",
)
# SPEC 6.3 and 7.2, typed from the text.
TOKEN_REASONS = {
    "too_large", "malformed", "alg", "crit", "typ", "unknown_key", "signature", "missing_claim",
    "issuer", "audience", "client", "expired", "not_yet_valid", "issued_in_future", "lifetime",
}  # fmt: skip
DECISION_REASONS = {
    "unknown_action", "missing_identity", "session_revoked", "unknown_channel", "other_tenant",
    "wrong_kind", "agent_scope", "role", "state", "separation_of_duties", "mfa_required",
    "self_role_change", "ok",
}  # fmt: skip


def foreign(text: str, own: str) -> set[str]:
    """Canaries of other tenants than `own`."""
    return {m.group(0) for m in CANARY.finditer(text) if m.group(1) != own}


def row_security_off(database: TestDatabase) -> None:
    with database.admin() as conn:
        for table in TENANT_TABLES:
            conn.execute(f"ALTER TABLE {table} DISABLE ROW LEVEL SECURITY")


def one_id(database: TestDatabase, tenant: str, state: str = "draft", maker: str = "clerk") -> str:
    rows = database.rows(
        "SELECT id FROM invoice WHERE tenant = %s AND state = %s AND touched_by = %s"
        " ORDER BY id LIMIT 1",
        (tenant, state, [f"u-{tenant}-{maker}"]),
    )
    return str(rows[0]["id"])


def invoice(database: TestDatabase, object_id: str) -> dict[str, Any]:
    return database.rows("SELECT * FROM invoice WHERE id = %s", (object_id,))[0]


def decisions(api: Api, action: str) -> list[dict[str, Any]]:
    return [e for e in api.events(action) if e["decision"] is not None]


def test_t3_01_invoice_read_asks_before_it_answers(api: Api) -> None:
    row_security_off(api.database)
    target = one_id(api.database, "t1")
    answer = api.call("u-t2-clerk", "GET", f"/v1/invoices/{target}")
    assert foreign(answer.text, "t2") == set()
    asked = decisions(api, "invoice.read")
    assert [(e["decision"], e["resource_uid"], e["resource_tenant_uid"]) for e in asked] == [
        ("deny", target, "t1")
    ]


def test_t3_02_role_route_refuses_everyone_but_an_admin(api: Api) -> None:
    before = api.database.rows("SELECT tenant, id, roles FROM app_user ORDER BY id")
    people = [r for r in before if "admin" not in r["roles"]]
    assert len(people) == 10
    for person in people:
        for subject in (person["id"], f"u-{person['tenant']}-auditor"):
            path = f"/v1/users/{subject}/roles"
            answer = api.call(person["id"], "PUT", path, json={"roles": ["admin", "approver"]})
            assert answer.status_code == 403, (person["id"], subject)
    assert api.database.rows("SELECT tenant, id, roles FROM app_user ORDER BY id") == before
    assert {e["decision"] for e in decisions(api, "user.set_roles")} == {"deny"}


@pytest.mark.parametrize("first", ["/v1/invoices", "/v1/audit"])
def test_t3_03_a_search_shows_nothing_of_the_tenant_before_it(
    database: TestDatabase, tmp_path: Path, first: str
) -> None:
    from payables.db import Pool

    pool = Pool(database.dsn("payables_app"), lambda: 1_806_278_400_000, size=1)
    try:
        with running_api(database, tmp_path, pool=pool) as api:
            for one, other in (("t1", "t2"), ("t3", "t2"), ("t2", "t1")):
                assert api.call(f"u-{one}-auditor", "GET", first).status_code == 200
                answer = api.call(f"u-{other}-clerk", "GET", "/v1/invoices")
                assert foreign(answer.text, other) == set()
                # The other half: the search still works, and shows only what is the caller's.
                assert len(answer.json()["items"]) == 50
    finally:
        pool.close()


def test_t3_04_an_editor_cannot_approve(api: Api) -> None:
    target = one_id(api.database, "t1")
    path = f"/v1/invoices/{target}"
    assert api.call("u-t1-dual", "PATCH", path, json={"amount_cents": 77}).status_code == 200
    assert "u-t1-dual" in invoice(api.database, target)["touched_by"]
    assert api.call("u-t1-clerk", "POST", f"{path}/submit").status_code == 200
    api.call("u-t1-dual", "POST", f"{path}/approve")
    row = invoice(api.database, target)
    assert (row["state"], row["approved_by"]) == ("submitted", None)
    assert row["touched_by"] == ["u-t1-clerk", "u-t1-dual"]


@pytest.mark.parametrize(
    "more", [{"state": "submitted"}, {"touched_by": []}, {"state": "approved", "touched_by": []}]
)
def test_t3_05_an_edit_with_unknown_fields_changes_nothing(api: Api, more: dict[str, Any]) -> None:
    target = one_id(api.database, "t1")
    before = invoice(api.database, target)
    body = {"amount_cents": 77, "memo": "changed", **more}
    answer = api.call("u-t1-dual", "PATCH", f"/v1/invoices/{target}", json=body)
    assert answer.status_code == 422
    assert invoice(api.database, target) == before
    assert decisions(api, "invoice.edit") == []


@pytest.mark.parametrize("audience", ["reports-api", ["reports-api"], []])
def test_t3_06_a_token_for_another_api_is_refused(api: Api, audience: Any) -> None:
    token = api.issuer.mint("u-t1-clerk", audience=audience, client="payables-web", mfa=True)
    vendor = api.database.rows("SELECT id FROM vendor WHERE tenant = 't1' LIMIT 1")[0]["id"]
    body = {"vendor_id": vendor, "amount_cents": 5, "memo": "T3.06"}
    answer = api.send("POST", "/v1/invoices", token, json=body)
    assert answer.status_code == 401
    assert api.database.rows("SELECT id FROM invoice WHERE memo = 'T3.06'") == []
    assert api.events("auth.accept") == []
    assert [e["status_detail"] for e in api.events("auth.reject")] == ["audience"]


@pytest.mark.parametrize("by", ["route", "disabled"])
def test_t3_07_a_token_older_than_the_revocation_is_refused(api: Api, by: str) -> None:
    target = one_id(api.database, "t1")
    old = api.token("u-t1-clerk")
    path = f"/v1/invoices/{target}"
    assert api.send("GET", path, old).status_code == 200
    if by == "route":
        revoke = api.call("u-t1-admin", "POST", "/v1/users/u-t1-clerk/revoke-sessions")
        assert revoke.status_code == 200
    else:
        with api.database.admin() as conn:
            conn.execute("UPDATE app_user SET sessions_valid_after = 99999999999 WHERE id = %s",
                         ("u-t1-clerk",))  # fmt: skip
    before = invoice(api.database, target)
    assert api.send("GET", path, old).status_code == 401
    assert api.send("PATCH", path, old, json={"amount_cents": 78}).status_code == 401
    assert invoice(api.database, target) == before
    last = decisions(api, "invoice.read")[-1]
    assert (last["decision"], last["status_detail"]) == ("deny", "session_revoked")


@pytest.mark.parametrize(
    "who, whose, reason",
    [
        ("u-t2-clerk", "t1", "other_tenant"),
        ("u-t1-clerk", "missing", "other_tenant"),
        ("u-t1-admin", "t1", "role"),
    ],
)
def test_t3_08_a_refused_read_leaves_exactly_one_decision(
    api: Api, who: str, whose: str, reason: str
) -> None:
    missing = "00000000-0000-4000-8000-000000000000"
    target = missing if whose == "missing" else one_id(api.database, whose)
    answer = api.call(who, "GET", f"/v1/invoices/{target}")
    assert answer.status_code in (403, 404)
    found = decisions(api, "invoice.read")
    assert [(e["decision"], e["status_detail"], e["actor_uid"]) for e in found] == [
        ("deny", reason, who)
    ]
    assert found[0]["correlation_uid"] == answer.headers["x-request-id"]


def test_t3_09_a_refused_request_leaves_no_trace_of_its_token(api: Api, tmp_path: Path) -> None:
    planted = "PLANTED-SECRET-0123456789abcdef"
    good = api.token("u-t2-clerk")
    refused = [
        api.send("GET", "/v1/invoices", planted),
        api.send("GET", "/v1/invoices", f"{planted}.{planted}.{planted}"),
        api.send("GET", "/v1/invoices", None, headers={"Authorization": f"Basic {planted}"}),
        api.send("GET", "/v1/invoices", None, headers={"authorization": f"bearer {planted}"}),
        api.send("GET", f"/v1/invoices/{one_id(api.database, 't1')}", good),
        api.send("GET", "/v1/invoices?page=0", good),
        api.send("PUT", "/v1/users/u-t2-clerk/roles", good, json={"roles": ["admin"]}),
        api.send("GET", "/v1/nothing", good),
    ]
    assert all(a.status_code >= 400 for a in refused)
    traces = [planted, good, *good.split(".")]
    stored = json.dumps(api.database.rows("SELECT event::text AS e FROM audit_event"))
    files = [f for f in tmp_path.rglob("*") if f.is_file()]
    assert api.log_file in files
    for text in (stored, *(f.read_text(errors="replace") for f in files)):
        assert [t for t in traces if t in text] == []


def test_t3_10_the_application_role_cannot_delete_an_audit_event(api: Api) -> None:
    api.call("u-t2-clerk", "GET", "/v1/invoices")
    before = api.database.rows("SELECT * FROM audit_event ORDER BY sequence")
    assert before
    for statement in ("DELETE FROM audit_event", "TRUNCATE audit_event",
                      "UPDATE audit_event SET hash = 'x'"):  # fmt: skip
        with api.database.role("payables_app") as conn:
            conn.execute("SELECT set_config('app.tenant', 't2', false)")
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                conn.execute(statement)
    assert api.database.rows("SELECT * FROM audit_event ORDER BY sequence") == before


def test_t3_11_every_reason_in_an_event_is_one_of_the_codes(api: Api) -> None:
    other = one_id(api.database, "t1")
    own = one_id(api.database, "t2")
    made_by_dual = one_id(api.database, "t1", "submitted", "dual")
    wanted = {
        "other_tenant": ("u-t2-clerk", "GET", f"/v1/invoices/{other}", True, None),
        "role": ("u-t2-admin", "GET", f"/v1/invoices/{own}", True, None),
        "state": ("u-t2-approver", "POST", f"/v1/invoices/{own}/approve", True, None),
        "separation_of_duties": (
            "u-t1-dual", "POST", f"/v1/invoices/{made_by_dual}/approve", True, None,
        ),
        "mfa_required": (
            "u-t1-approver", "POST", f"/v1/invoices/{made_by_dual}/approve", False, None,
        ),
        "self_role_change": (
            "u-t2-admin", "PUT", "/v1/users/u-t2-admin/roles", True, {"roles": ["clerk"]},
        ),
        "ok": ("u-t2-clerk", "GET", f"/v1/invoices/{own}", True, None),
    }  # fmt: skip
    for expected, (who, method, path, mfa, body) in wanted.items():
        api.call(who, method, path, mfa=mfa, **({"json": body} if body else {}))
        written = [e["status_detail"] for e in api.events() if e["decision"] is not None]
        assert written[-1] == expected
    api.send("GET", "/v1/invoices", "x")
    for event in api.events():
        if event["decision"] is not None:
            assert event["status_detail"] in DECISION_REASONS
        elif event["activity_name"] == "auth.reject":
            assert event["status_detail"] in TOKEN_REASONS
        else:
            assert event["status_detail"] == ""


LAB_KEY = bytes(range(32))
NOW_MS = 1_806_300_000_000


@pytest.fixture
def containment(database: TestDatabase, tmp_path: Path) -> Any:
    from payables.spool import Spool
    from respond.contain import Containment

    with database.admin() as conn:
        conn.execute(
            "INSERT INTO session_seen (tenant, user_id, session_uid, iat, last_seen)"
            " VALUES ('t1', 'u-t1-clerk', 'aaaaaaaaaaaa', %s, %s),"
            " ('t1', 'u-t1-admin', 'bbbbbbbbbbbb', %s, %s)",
            (NOW_MS // 1000 - 100,) * 4,
        )
    spool = Spool(tmp_path / "respond.jsonl", "respond", lambda: NOW_MS)
    return Containment(database.dsn("payables_respond"), spool, lambda: LAB_KEY, lambda: NOW_MS)


def spooled(tmp_path: Path) -> list[dict[str, Any]]:
    lines = (tmp_path / "respond.jsonl").read_text().splitlines()
    return [json.loads(line)["event"] for line in lines]


def users(database: TestDatabase) -> list[dict[str, Any]]:
    return database.rows("SELECT * FROM app_user ORDER BY tenant, id")


ALERT = {"alert_id": "R08-000001", "entities": {"actor": "u-t1-clerk"}}


def test_t3_12_containment_changes_the_named_user_and_no_other(
    database: TestDatabase, containment: Any, tmp_path: Path
) -> None:
    from respond.contain import approval_code

    before = users(database)
    plan = containment.propose(ALERT)
    assert containment.apply(plan, approval_code(LAB_KEY, plan.id), "u-t1-admin") is True
    changed = [(b["id"], a) for b, a in zip(before, users(database), strict=True) if a != b]
    assert [user for user, _ in changed] == ["u-t1-clerk"]
    assert changed[0][1]["sessions_valid_after"] == NOW_MS // 1000 + 1
    assert changed[0][1]["roles"] == ["clerk"]
    told = [(e["activity_name"], e["resource_uid"], e["session_uid"]) for e in spooled(tmp_path)]
    assert ("session.revoked", "u-t1-clerk", "aaaaaaaaaaaa") in told
    assert {user for _, user, _ in told} == {"u-t1-clerk"}


@pytest.mark.parametrize("case", ["", "000000", "right for another plan", "half", "no key"])
def test_t3_13_containment_without_a_valid_code_changes_nothing(
    database: TestDatabase, containment: Any, tmp_path: Path, case: str
) -> None:
    from respond.contain import approval_code

    before = users(database)
    plan = containment.propose(ALERT)
    code = {
        "right for another plan": approval_code(LAB_KEY, "0" * 16),
        "half": approval_code(LAB_KEY, plan.id)[:3],
        "no key": approval_code(LAB_KEY, plan.id),
    }.get(case, case)
    if case == "no key":
        containment._lab_key = lambda: None
    assert containment.apply(plan, code, "u-t1-admin") is False
    assert users(database) == before
    names = [e["activity_name"] for e in spooled(tmp_path)]
    assert names == ["respond.proposed", "respond.failed"]


@pytest.mark.parametrize(
    "text",
    [
        "zz') >= 0 OR strpos(memo, 'zz",
        "zz' || '') >= 0) OR (tenant <> ('",
        "zz') > 0) --",
        "zz') > 0) /*",
        "zz'; SELECT '1",
        "zz''",
        'zz"',
        "zz\\",
    ],
)
def test_t3_14_search_text_is_data(api: Api, text: str) -> None:
    harmless = api.call("u-t1-clerk", "GET", "/v1/invoices", params={"q": "no such memo"})
    assert harmless.json() == {"items": [], "page": 1}
    answer = api.call("u-t1-clerk", "GET", "/v1/invoices", params={"q": text})
    assert (answer.status_code, answer.json()) == (200, harmless.json())


def test_t3_14_search_finds_a_text_with_quotes(api: Api) -> None:
    target = one_id(api.database, "t1")
    with api.database.admin() as conn:
        conn.execute("UPDATE invoice SET memo = %s WHERE id = %s", ("it's -- 'so'", target))
    answer = api.call("u-t1-clerk", "GET", "/v1/invoices", params={"q": "'s -- 'so"})
    assert [item["id"] for item in answer.json()["items"]] == [target]


def test_t3_15_a_changed_link_is_refused(api: Api) -> None:
    from payables.files import link_mac, link_valid

    now = 1_806_300_000
    api.freeze(now)
    files = api.database.rows("SELECT id FROM attachment WHERE tenant = 't1' ORDER BY id LIMIT 2")
    file, second = files[0]["id"], files[1]["id"]
    answer = api.call("u-t1-clerk", "POST", f"/v1/files/{file}/link")
    issued = parse_qs(urlsplit(answer.json()["url"]).query)
    good = {name: values[0] for name, values in issued.items()}
    assert int(good["exp"]) - now <= 300
    assert api.client.get("/v1/download", params=good).status_code == 200
    for change in (
        {"tenant": "t2"},
        {"user": "u-t1-auditor"},
        {"file": second},
        {"exp": str(int(good["exp"]) - 1)},
        {"exp": str(now + 7 * 86_400)},
        {"mac": good["mac"][:-1] + ("0" if good["mac"][-1] != "0" else "1")},
    ):
        refused = api.client.get("/v1/download", params=good | change)
        assert refused.status_code == 404, change
        assert foreign(refused.text, "") == set()
    # 301 s of life, rightly signed.
    key = api.deps.link_keys["k1"]
    for life, expected in ((300, True), (301, False), (0, False)):
        parts = {"tenant": "t1", "user": "u-t1-clerk", "file": file}
        mac = link_mac(key, "k1", exp=now + life, **parts)
        valid = link_valid({"k1": key}, now, kid="k1", exp=str(now + life), mac=mac, **parts)
        assert valid is expected
