"""T1.08 to T1.10, T1.23 and SPEC 5.1, 5.6, 5.7: what the routes answer."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from tests.security.allow_table import ROUTES
from tests.security.world import BODIES, MISSING, PERSON, Objects, dump, request, unwritten
from tests.support import Api, TestDatabase, needs, running_api

needs("payables/app.py", "payables/authz.py")

pytestmark = [pytest.mark.db, pytest.mark.needs_authz]
WITH_ID = [action for action, (_, path) in ROUTES.items() if "{id}" in path]
BAD = ("\x00", "a\x00b")


@pytest.fixture
def mine(database: TestDatabase) -> Objects:
    return Objects(database, "t1")


@pytest.fixture
def theirs(database: TestDatabase) -> Objects:
    return Objects(database, "t2")


def is_error(answer: Any, status: int, code: str) -> None:
    assert (answer.status_code, answer.json().get("error")) == (status, code)
    assert answer.json() == {"error": code, "request_id": answer.headers["x-request-id"]}


def same(answer: Any) -> tuple[int, Any, dict[str, str]]:
    """Status, body and headers, the request id aside."""
    headers = {k: v for k, v in answer.headers.items() if k.lower() != "x-request-id"}
    body = {k: v for k, v in answer.json().items() if k != "request_id"}
    return answer.status_code, body, headers


# T1.23 ------------------------------------------------------------------------------------------


def paths(api: Api) -> set[tuple[str, str]]:
    found = set()
    for route in api.app.routes:
        methods = getattr(route, "methods", None)
        assert methods, f"{route} is no plain route"
        found |= {(method, route.path) for method in methods}
    return found


def test_t1_23_inventory(api: Api) -> None:
    assert paths(api) == {*ROUTES.values(), ("GET", "/healthz"), ("GET", "/v1/download")}
    assert len(ROUTES) == 14


def test_t1_23_with_the_lab_key(database: TestDatabase, tmp_path: Path) -> None:
    with running_api(database, tmp_path, lab_key=bytes(range(32))) as api:
        assert paths(api) == {
            *ROUTES.values(),
            *(("GET", p) for p in ("/healthz", "/v1/download", "/lab/challenge")),
        }


@pytest.mark.parametrize(
    "path", ["/", "/docs", "/redoc", "/openapi.json", "/metrics", "/v1", "/lab/challenge"]
)
def test_t1_23_nothing_else_answers(api: Api, path: str) -> None:
    is_error(api.call("u-t1-admin", "GET", path), 404, "not_found")


def test_t1_23_healthz_holds_no_data(api: Api) -> None:
    answer = api.send("GET", "/healthz")
    assert answer.status_code == 200
    assert set(answer.json()) <= {"status"}


def test_t0_15_challenge_vector(database: TestDatabase, tmp_path: Path) -> None:
    with running_api(database, tmp_path, lab_key=bytes(range(32))) as api:
        answer = api.send("GET", "/lab/challenge?n=00112233445566778899aabbccddeeff")
        assert answer.status_code == 200
        assert (
            answer.text.strip()
            == "d1f2611c286e779c19bbd473ad0e0159f3dccca2a8636e3b6007c4d124fecb04"
        )
        for n in ("", "00", "0" * 31, "0" * 33, "G" * 32, "0" * 31 + "٠", "a|b" + "0" * 29):
            refused = api.send("GET", "/lab/challenge", params={"n": n})
            assert refused.status_code == 422, n


def test_t0_15_without_the_key_file(api: Api) -> None:
    answer = api.send("GET", "/lab/challenge?n=00112233445566778899aabbccddeeff")
    assert answer.status_code == 404


def test_t0_15_the_issuer_answers_it_too() -> None:
    from starlette.testclient import TestClient

    from idp.issuer import Issuer, create_app

    path = "/lab/challenge?n=00112233445566778899aabbccddeeff"
    with TestClient(create_app(Issuer(lambda: 1800000000), bytes(range(32)))) as client:
        text = client.get(path).text
        assert text == "d1f2611c286e779c19bbd473ad0e0159f3dccca2a8636e3b6007c4d124fecb04"
    with TestClient(create_app(Issuer(lambda: 1800000000))) as client:
        assert client.get(path).status_code == 404


# T1.08 ------------------------------------------------------------------------------------------


def test_t1_08_the_four_request_models(api: Api) -> None:
    """The bodies of this test are all the bodies there are."""
    schema = api.app.openapi()
    with_body = {
        (method.upper(), path)
        for path, item in schema["paths"].items()
        for method, operation in item.items()
        if "requestBody" in operation
    }
    assert with_body == {ROUTES[action] for action in BODIES}


@pytest.mark.parametrize("action", sorted(BODIES))
@pytest.mark.parametrize("extra", ["state", "touched_by", "tenant", "id", "version", "x", ""])
def test_t1_08_one_extra_field(api: Api, mine: Objects, action: str, extra: str) -> None:
    before = dump(api.database, unwritten())
    method, path = ROUTES[action]
    good = {**BODIES[action]}
    if action == "invoice.create":
        good["vendor_id"] = mine.vendor
    url, person = path.replace("{id}", mine.id_for(action)), f"u-t1-{PERSON[action]}"
    is_error(api.call(person, method, url, json={**good, extra: "draft"}), 422, "invalid")
    assert dump(api.database, unwritten()) == before
    assert api.call(person, method, url, json=good).status_code == 200, "the control"


@pytest.mark.parametrize("action", sorted(BODIES))
@pytest.mark.parametrize(
    "content", [b"", b"{", b"[]", b"null", b'"x"', b"\xff", b"[" * 60000, b'{"a":' * 10000]
)
def test_t1_08_a_body_of_another_form(api: Api, mine: Objects, action: str, content: bytes) -> None:
    method, path = ROUTES[action]
    answer = api.call(
        f"u-t1-{PERSON[action]}",
        method,
        path.replace("{id}", mine.id_for(action)),
        content=content,
        headers={"Content-Type": "application/json"},
    )
    is_error(answer, 422, "invalid")


# T1.09 ------------------------------------------------------------------------------------------


@pytest.mark.parametrize("action", WITH_ID)
def test_t1_09_foreign_and_missing_look_the_same(api: Api, theirs: Objects, action: str) -> None:
    for role in ("clerk", "approver", "admin", "auditor"):
        for mfa in (True, False):
            person = f"u-t1-{role}"
            foreign = request(api, action, person, theirs.id_for(action), mfa=mfa)
            missing = request(api, action, person, MISSING, mfa=mfa)
            is_error(foreign, 404, "not_found")
            is_error(missing, 404, "not_found")
            assert same(foreign) == same(missing)


@pytest.mark.parametrize("action", WITH_ID)
def test_t1_09_revoked_session(api: Api, mine: Objects, theirs: Objects, action: str) -> None:
    person = f"u-t1-{PERSON[action]}"
    with api.database.admin() as conn:
        conn.execute(
            "UPDATE app_user SET sessions_valid_after = 9999999999 WHERE id = %s", (person,)
        )
    answers = [
        request(api, action, person, target)
        for target in (mine.id_for(action), theirs.id_for(action), MISSING)
    ]
    for answer in answers:
        is_error(answer, 401, "unauthenticated")
    assert same(answers[0]) == same(answers[1]) == same(answers[2])


def test_t1_09_another_tenants_vendor_and_a_missing_one_in_a_body(
    api: Api, theirs: Objects
) -> None:
    foreign = request(api, "invoice.create", "u-t1-clerk", vendor=theirs.vendor)
    missing = request(api, "invoice.create", "u-t1-clerk", vendor=MISSING)
    assert foreign.status_code >= 400
    assert same(foreign) == same(missing)


def test_t1_09_an_odd_id_is_a_missing_object(api: Api) -> None:
    for text in ("x", "%27", "..%2f", "1%20or%201", "%E2%80%A8", "-", "t2"):
        is_error(api.call("u-t1-clerk", "GET", f"/v1/invoices/{text}"), 404, "not_found")


# T1.10 ------------------------------------------------------------------------------------------


@pytest.fixture
def quiet(api: Api) -> Iterator[Api]:
    """No database error and no stack in the log when the test is over."""
    yield api
    text = api.log_text()
    for word in ("psycopg", "Traceback", "DataError", "invalid byte sequence", "0x00"):
        assert word not in text


@pytest.mark.parametrize("text", BAD)
def test_t1_10_nul(quiet: Api, mine: Objects, text: str) -> None:
    api = quiet
    is_error(api.call("u-t1-clerk", "GET", "/v1/invoices", params={"q": text}), 422, "invalid")
    create = {"vendor_id": mine.vendor, "amount_cents": 1, "memo": "m"}
    for field in ("vendor_id", "memo"):
        body = {**create, field: text}
        is_error(api.call("u-t1-clerk", "POST", "/v1/invoices", json=body), 422, "invalid")
    path = f"/v1/invoices/{mine.draft}"
    is_error(api.call("u-t1-clerk", "PATCH", path, json={"memo": text}), 422, "invalid")
    path = f"/v1/vendors/{mine.vendor}/bank-changes"
    is_error(api.call("u-t1-clerk", "POST", path, json={"account_token": text}), 422, "invalid")
    for action in WITH_ID:
        method, path = ROUTES[action]
        url = path.replace("{id}", text.replace("\x00", "%00"))
        answer = api.call(f"u-t1-{PERSON[action]}", method, url, json=BODIES.get(action))
        assert answer.status_code in (404, 422), action
    for name in ("kid", "tenant", "user", "file", "exp", "mac"):
        query = dict.fromkeys(("kid", "tenant", "user", "file", "exp", "mac"), "1") | {name: text}
        assert api.send("GET", "/v1/download", params=query).status_code in (404, 422), name


def test_t1_10_search_text_of_101_characters(quiet: Api) -> None:
    for text, status in (("x" * 100, 200), ("x" * 101, 422), ("é" * 100, 200)):
        answer = quiet.call("u-t1-clerk", "GET", "/v1/invoices", params={"q": text})
        assert answer.status_code == status


@pytest.mark.parametrize("chunked", [False, True])
def test_t1_10_body_of_64_kilobytes(quiet: Api, mine: Objects, chunked: bool) -> None:
    import json

    small = json.dumps({"memo": "padded"}).encode()
    for size, status in ((65_536, 200), (65_537, 422), (1_000_000, 422)):
        body = small + b" " * (size - len(small))
        content: Any = iter([body[:1000], body[1000:]]) if chunked else body
        answer = quiet.call(
            "u-t1-clerk",
            "PATCH",
            f"/v1/invoices/{mine.draft}",
            content=content,
            headers={"Content-Type": "application/json"},
        )
        assert answer.status_code == status, size
    is_error(answer, 422, "invalid")


@pytest.mark.parametrize(
    ("amount", "status"),
    [
        (1, 200),
        (10**12, 200),
        (0, 422),
        (-1, 422),
        (10**12 + 1, 422),
        (10**30, 422),
        (1.5, 422),
        ("100", 422),
        (True, 422),
        (None, 422),
        ([1], 422),
    ],
)
def test_t1_10_amounts_are_integers(quiet: Api, mine: Objects, amount: Any, status: int) -> None:
    body = {"vendor_id": mine.vendor, "amount_cents": amount, "memo": "m"}
    assert quiet.call("u-t1-clerk", "POST", "/v1/invoices", json=body).status_code == status


def test_t1_10_lone_surrogate(quiet: Api, mine: Objects) -> None:
    answer = quiet.call(
        "u-t1-clerk",
        "PATCH",
        f"/v1/invoices/{mine.draft}",
        content=b'{"memo": "\\ud800"}',
        headers={"Content-Type": "application/json"},
    )
    is_error(answer, 422, "invalid")


def test_t1_10_page_size(api: Api) -> None:
    assert len(api.call("u-t1-clerk", "GET", "/v1/invoices").json()["items"]) == 50


# SPEC 5.1, 5.6, 5.7 -----------------------------------------------------------------------------


def row(api: Api, table: str, key: str) -> dict[str, Any]:
    return api.database.rows(f"SELECT * FROM {table} WHERE id = %s", (key,))[0]


def test_the_life_of_an_invoice(api: Api, mine: Objects) -> None:
    made = request(api, "invoice.create", "u-t1-dual", vendor=mine.vendor)
    assert made.status_code == 200
    key = made.json()["id"]
    found = row(api, "invoice", key)
    assert (found["tenant"], found["state"], found["touched_by"]) == ("t1", "draft", ["u-t1-dual"])
    assert request(api, "invoice.edit", "u-t1-clerk", key).status_code == 200
    found = row(api, "invoice", key)
    assert set(found["touched_by"]) == {"u-t1-dual", "u-t1-clerk"}
    assert found["memo"] == "changed"
    is_error(request(api, "invoice.approve", "u-t1-approver", key), 409, "conflict")
    assert request(api, "invoice.submit", "u-t1-clerk", key).status_code == 200
    assert row(api, "invoice", key)["state"] == "submitted"
    is_error(request(api, "invoice.edit", "u-t1-clerk", key), 409, "conflict")
    is_error(request(api, "invoice.approve", "u-t1-dual", key), 403, "forbidden")
    is_error(request(api, "invoice.approve", "u-t1-approver", key, mfa=False), 403, "step_up")
    is_error(request(api, "invoice.approve", "u-t1-clerk", key), 403, "forbidden")
    assert row(api, "invoice", key)["state"] == "submitted"
    assert request(api, "invoice.approve", "u-t1-approver", key).status_code == 200
    found = row(api, "invoice", key)
    assert (found["state"], found["approved_by"]) == ("approved", "u-t1-approver")
    for action in ("invoice.approve", "invoice.reject"):
        is_error(request(api, action, "u-t1-approver", key), 409, "conflict")
    assert row(api, "invoice", key) == found


def test_the_submitter_has_touched_it(api: Api, mine: Objects) -> None:
    assert request(api, "invoice.submit", "u-t1-dual", mine.draft).status_code == 200
    assert "u-t1-dual" in row(api, "invoice", mine.draft)["touched_by"]
    is_error(request(api, "invoice.approve", "u-t1-dual", mine.draft), 403, "forbidden")


def test_the_maker_may_reject(api: Api, mine: Objects) -> None:
    request(api, "invoice.submit", "u-t1-dual", mine.draft)
    assert request(api, "invoice.reject", "u-t1-dual", mine.draft).status_code == 200
    assert row(api, "invoice", mine.draft)["state"] == "rejected"


def test_the_life_of_a_bank_change(api: Api, mine: Objects) -> None:
    made = request(api, "vendor.propose_bank_change", "u-t1-dual", mine.vendor)
    assert made.status_code == 200
    key = made.json()["id"]
    found = row(api, "bank_change", key)
    assert (found["state"], found["touched_by"]) == ("proposed", ["u-t1-dual"])
    is_error(request(api, "vendor.approve_bank_change", "u-t1-dual", key), 403, "forbidden")
    answer = request(api, "vendor.approve_bank_change", "u-t1-approver", key, mfa=False)
    is_error(answer, 403, "step_up")
    assert request(api, "vendor.approve_bank_change", "u-t1-approver", key).status_code == 200
    found = row(api, "bank_change", key)
    assert (found["state"], found["approved_by"]) == ("approved", "u-t1-approver")
    is_error(request(api, "vendor.approve_bank_change", "u-t1-approver", key), 409, "conflict")


def test_roles_are_set_and_not_by_oneself(api: Api) -> None:
    answer = request(api, "user.set_roles", "u-t1-admin", "u-t1-clerk")
    assert answer.status_code == 200
    assert row(api, "app_user", "u-t1-clerk")["roles"] == ["auditor"]
    is_error(request(api, "user.set_roles", "u-t1-admin", "u-t1-admin"), 403, "forbidden")
    is_error(request(api, "user.set_roles", "u-t1-admin", "u-t1-dual", mfa=False), 403, "step_up")
    assert row(api, "app_user", "u-t1-admin")["roles"] == ["admin"]
    for roles in (["root"], "admin", [["admin"]], ["clerk"] * 5):
        answer = api.call("u-t1-admin", "PUT", "/v1/users/u-t1-dual/roles", json={"roles": roles})
        is_error(answer, 422, "invalid")


ROLE_OF = {
    "clerk": "u-t1-clerk",
    "approver": "u-t1-approver",
    "admin": "u-t1-admin",
    "auditor": "u-t1-auditor",
}


@pytest.mark.parametrize("action", sorted(ROUTES))
def test_the_role_matrix(api: Api, mine: Objects, action: str) -> None:
    from tests.security.allow_table import TABLE

    for role, person in ROLE_OF.items():
        if role in TABLE[action].roles:
            continue
        answer = request(api, action, person, mine.id_for(action), mine.vendor)
        is_error(answer, 403, "forbidden")
    assert "CANARY" not in answer.text


@pytest.mark.parametrize(
    "headers",
    [
        {},
        {"Authorization": ""},
        {"Authorization": "Bearer"},
        {"Authorization": "Bearer "},
        {"Authorization": "Basic dTpw"},
        {"Authorization": "Bearer x.y.z"},
        {"Authorization": "Bearer " + "x" * 9000},
    ],
)
def test_without_a_good_token(api: Api, mine: Objects, headers: dict[str, str]) -> None:
    for action, (method, path) in ROUTES.items():
        url = path.replace("{id}", mine.id_for(action))
        answer = api.send(method, url, headers=headers, json=BODIES.get(action))
        is_error(answer, 401, "unauthenticated")


def test_a_token_of_nobody(api: Api) -> None:
    is_error(api.call("u-t1-stranger", "GET", "/v1/invoices"), 401, "unauthenticated")


def test_the_server_makes_the_request_id(api: Api) -> None:
    seen = set()
    for path in ("/v1/invoices", "/healthz", "/nothing"):
        for _ in range(3):
            answer = api.call("u-t1-clerk", "GET", path, headers={"X-Request-Id": "mine"})
            seen.add(answer.headers["x-request-id"])
    assert len(seen) == 9
    assert "mine" not in seen


def test_an_answer_never_says_the_reason(api: Api, mine: Objects, theirs: Objects) -> None:
    from tests.security.allow_table import REFUSALS

    answers = [
        request(api, "invoice.read", "u-t1-clerk", theirs.draft),
        request(api, "invoice.approve", "u-t1-dual", mine.submitted, mfa=False),
        request(api, "user.set_roles", "u-t1-admin", "u-t1-admin"),
        request(api, "invoice.approve", "u-t1-clerk", mine.submitted),
    ]
    for answer in answers:
        assert not any(reason in answer.text for reason in REFUSALS if reason != "state")
