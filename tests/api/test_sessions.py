"""T1.15 to T1.17 through the API: sessions, revocation and file links (SPEC 6.6, 6.7)."""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import parse_qs, urlencode, urlsplit

import pytest

from tests.security.world import Objects
from tests.support import LINK_KEY, Api, TestDatabase, needs

needs("payables/app.py", "payables/authz.py", "payables/sessions.py")

from payables.files import link_mac  # noqa: E402
from payables.sessions import session_valid, valid_after  # noqa: E402

pytestmark = [pytest.mark.db, pytest.mark.needs_authz]
T = 1800000000


@pytest.fixture
def mine(database: TestDatabase) -> Objects:
    return Objects(database, "t1")


def user(api: Api, name: str, column: str, value: Any) -> None:
    with api.database.admin() as conn:
        conn.execute(f"UPDATE app_user SET {column} = %s WHERE id = %s", (value, name))


def status(api: Api, token: str, path: str = "/v1/invoices") -> int:
    return int(api.send("GET", path, token).status_code)


# T1.15 ------------------------------------------------------------------------------------------


def test_t1_15_rotation(api: Api) -> None:
    api.freeze(T)
    api.issuer.rotate()  # a signing key made at T
    old = api.token("u-t1-clerk")
    assert status(api, old) == 200
    api.freeze(T + 70)
    api.issuer.rotate()
    new = api.token("u-t1-clerk")
    assert status(api, new) == 200
    assert status(api, old) == 200
    api.freeze(T + 314)
    assert status(api, old) == 200
    api.freeze(T + 315)
    assert status(api, old) == 401
    assert status(api, new) == 200


@pytest.mark.xfail(
    strict=True,
    reason="T1.15 (old valid until it ends): a signing key that is older than 600 s is dropped "
    "from the key set at the rotation, although a token it signed a second ago is still valid",
)
def test_t1_15_a_key_that_signed_for_a_long_time_is_still_served_after_the_rotation() -> None:
    import json

    import jwt

    from idp.issuer import Issuer

    now = [T]
    issuer = Issuer(lambda: now[0])
    now[0] = T + 3600
    kid = jwt.get_unverified_header(issuer.mint("u-t1-clerk"))["kid"]
    issuer.rotate()
    assert kid in [key["kid"] for key in json.loads(issuer.key_set())["keys"]]


# T1.16 ------------------------------------------------------------------------------------------


def test_t1_16_role_removed(api: Api) -> None:
    token = api.token("u-t1-clerk")
    assert status(api, token) == 200
    user(api, "u-t1-clerk", "roles", [])
    assert status(api, token) == 403
    user(api, "u-t1-clerk", "roles", ["auditor"])
    assert status(api, token) == 200
    assert status(api, token, "/v1/audit") == 200


def test_t1_16_user_disabled(api: Api) -> None:
    token = api.token("u-t1-clerk")
    assert status(api, token) == 200
    user(api, "u-t1-clerk", "disabled", True)
    answer = api.send("GET", "/v1/invoices", token)
    assert (answer.status_code, answer.json()["error"]) == (401, "unauthenticated")


def test_t1_16_sessions_revoked(api: Api) -> None:
    token, other = api.token("u-t1-clerk"), api.token("u-t1-dual")
    assert status(api, token) == status(api, other) == 200
    done = api.call("u-t1-admin", "POST", "/v1/users/u-t1-clerk/revoke-sessions")
    assert done.status_code == 200
    assert status(api, token) == 401
    assert status(api, other) == 200, "nobody else"


@pytest.mark.parametrize(
    ("iat", "after", "valid"),
    [(T, 0, True), (T, T, True), (T, T + 1, False), (T + 1, T + 1, True), (T + 10, T + 1, True)],
    ids=["RVX01", "RVX02", "RVX03", "RVX04", "RVX05"],
)
def test_t1_16_rvx(api: Api, iat: int, after: int, valid: bool) -> None:
    assert session_valid(False, iat, after) is valid
    assert session_valid(True, iat, after) is False, "disabled"
    user(api, "u-t1-clerk", "sessions_valid_after", after)
    api.freeze(iat)
    token = api.token("u-t1-clerk")
    api.freeze(T)
    assert status(api, token) == (200 if valid else 401)


def test_t1_16_revoking_in_the_same_second(api: Api) -> None:
    api.freeze(T)
    token = api.token("u-t1-clerk")
    api.call("u-t1-admin", "POST", "/v1/users/u-t1-clerk/revoke-sessions")
    rows = api.database.rows("SELECT * FROM app_user WHERE id = 'u-t1-clerk'")
    assert rows[0]["sessions_valid_after"] == T + 1 == valid_after(T)
    assert status(api, token) == 401
    api.freeze(T + 1)
    assert status(api, api.token("u-t1-clerk")) == 200


def revoked(api: Api, name: str) -> list[dict[str, Any]]:
    return [e for e in api.events("session.revoked") if e["resource_uid"] == name]


def test_t1_16_one_event_for_each_session_seen(api: Api) -> None:
    api.freeze(T)
    tokens = [api.token("u-t1-clerk") for _ in range(3)]
    for token in tokens:
        status(api, token)
        status(api, token)
    uids = {e["session_uid"] for e in api.events("auth.accept") if e["actor_uid"] == "u-t1-clerk"}
    assert len(uids) == 3
    status(api, api.token("u-t1-dual"))
    api.call("u-t1-admin", "POST", "/v1/users/u-t1-clerk/revoke-sessions")
    found = revoked(api, "u-t1-clerk")
    assert len(found) == 3
    assert {e["session_uid"] for e in found} == uids
    assert {e["actor_uid"] for e in found} == {"u-t1-admin"}


def test_t1_16_a_session_seen_900_seconds_ago(api: Api) -> None:
    api.freeze(T)
    status(api, api.token("u-t1-clerk"))
    api.freeze(T + 100)
    status(api, api.token("u-t1-clerk"))
    api.freeze(T + 901)
    api.call("u-t1-admin", "POST", "/v1/users/u-t1-clerk/revoke-sessions")
    assert len(revoked(api, "u-t1-clerk")) == 1
    assert revoked(api, "u-t1-clerk")[0]["session_uid"] != ""


def test_t1_16_a_person_without_a_session(api: Api) -> None:
    done = api.call("u-t1-admin", "POST", "/v1/users/u-t1-auditor/revoke-sessions")
    assert done.status_code == 200
    assert [e["session_uid"] for e in revoked(api, "u-t1-auditor")] == [""]


def test_t1_16_a_revocation_never_goes_back(api: Api) -> None:
    api.freeze(T)
    user(api, "u-t1-clerk", "sessions_valid_after", T + 500)
    api.call("u-t1-admin", "POST", "/v1/users/u-t1-clerk/revoke-sessions")
    rows = api.database.rows("SELECT * FROM app_user WHERE id = 'u-t1-clerk'")
    assert rows[0]["sessions_valid_after"] >= T + 1
    api.freeze(T + 2)
    assert rows[0]["sessions_valid_after"] >= T + 500 or status(api, api.token("u-t1-clerk")) == 200


def test_t1_16_refused_revocation_writes_nothing(api: Api) -> None:
    for person, target in (("u-t1-clerk", "u-t1-dual"), ("u-t1-admin", "u-t2-clerk")):
        answer = api.call(person, "POST", f"/v1/users/{target}/revoke-sessions")
        assert answer.status_code in (403, 404)
        assert revoked(api, target) == []
        rows = api.database.rows("SELECT * FROM app_user WHERE id = %s", (target,))
        assert rows[0]["sessions_valid_after"] == 0


# T1.17 ------------------------------------------------------------------------------------------


def issue(api: Api, mine: Objects) -> dict[str, str]:
    answer = api.call("u-t1-clerk", "POST", f"/v1/files/{mine.file}/link")
    assert answer.status_code == 200
    parts = urlsplit(answer.json()["url"])
    assert parts.path == "/v1/download"
    query = {k: v[0] for k, v in parse_qs(parts.query).items()}
    assert answer.json()["expires_at"] == int(query["exp"])
    return query


def download(api: Api, query: dict[str, str]) -> Any:
    return api.send("GET", f"/v1/download?{urlencode(query)}")


def test_t1_17_a_link_is_issued_and_used(api: Api, mine: Objects) -> None:
    api.freeze(T)
    query = issue(api, mine)
    assert query["exp"] == str(T + 300)
    assert query["mac"] == link_mac(LINK_KEY, "k1", "t1", "u-t1-clerk", mine.file, T + 300)
    rows = api.database.rows("SELECT * FROM link_issue")
    assert [(r["tenant"], r["user_id"], r["file_id"], r["expires_at"]) for r in rows] == [
        ("t1", "u-t1-clerk", mine.file, T + 300)
    ]
    for _ in range(2):
        answer = download(api, query)
        assert answer.status_code == 200
        assert re.search("CANARY-t1-", answer.text)
        assert answer.headers["content-type"].startswith("text/plain")
    used = api.events("link.use")
    assert len(used) == 2, "each use is logged"
    for event in used:
        assert (event["resource_uid"], event["resource_tenant_uid"]) == (mine.file, "t1")


def test_t1_17_the_end(api: Api, mine: Objects) -> None:
    api.freeze(T)
    query = issue(api, mine)
    api.freeze(T + 299)
    assert download(api, query).status_code == 200
    api.freeze(T + 300)
    assert download(api, query).status_code == 404


def test_t1_17_another_tenant_user_file_or_end(api: Api, mine: Objects) -> None:
    api.freeze(T)
    query = issue(api, mine)
    others = api.database.rows("SELECT tenant, id FROM attachment ORDER BY tenant, id")
    own = next(r["id"] for r in others if r["tenant"] == "t1" and r["id"] != mine.file)
    foreign = next(r["id"] for r in others if r["tenant"] == "t2")
    for changes in (
        {"tenant": "t2"},
        {"user": "u-t1-approver"},
        {"file": own},
        {"file": foreign},
        {"exp": str(T + 299)},
        {"exp": str(T + 301)},
        {"kid": "k9"},
        {"mac": "0" * 64},
    ):
        assert download(api, {**query, **changes}).status_code == 404, changes
    assert download(api, query).status_code == 200


def signed(api: Api, tenant: str, name: str, file: str, exp: int) -> dict[str, str]:
    mac = link_mac(LINK_KEY, "k1", tenant, name, file, exp)
    values = {"kid": "k1", "tenant": tenant, "user": name, "file": file, "exp": str(exp)}
    return {**values, "mac": mac}


def test_t1_17_301_seconds_with_a_right_mac(api: Api, mine: Objects) -> None:
    api.freeze(T)
    assert download(api, signed(api, "t1", "u-t1-clerk", mine.file, T + 301)).status_code == 404
    assert download(api, signed(api, "t1", "u-t1-clerk", mine.file, T + 300)).status_code == 200


def test_t1_17_the_file_belongs_to_the_tenant(api: Api, database: TestDatabase) -> None:
    """Even a right MAC does not reach another tenant's file."""
    api.freeze(T)
    theirs = Objects(database, "t2")
    answer = download(api, signed(api, "t1", "u-t1-clerk", theirs.file, T + 300))
    assert answer.status_code == 404
    assert "CANARY" not in answer.text


def test_t1_17_refused_links_look_alike(api: Api, mine: Objects) -> None:
    api.freeze(T)
    query = issue(api, mine)
    answers = [
        download(api, {**query, "mac": "0" * 64}),
        download(api, {**query, "kid": "k9"}),
        download(api, signed(api, "t1", "u-t1-clerk", "no-such-file", T + 300)),
    ]
    assert {(a.status_code, a.json()["error"]) for a in answers} == {(404, "not_found")}
