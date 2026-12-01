"""Shared by the layer tests: a request for each of the 14 routes, dumps, a swapped decision."""

from __future__ import annotations

import json
import secrets
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

import pytest
from psycopg import sql
from psycopg.conninfo import make_conninfo

from tests.security.allow_table import ROUTES
from tests.support import Api, TestDatabase

TENANTS = ("t1", "t2", "t3")
TABLES = (
    "app_user",
    "vendor",
    "invoice",
    "attachment",
    "bank_change",
    "link_issue",
    "session_seen",
    "audit_event",
)
# Written by every request, refused or not (SPEC 5.6, 6.6).
WRITTEN_ANYWAY = ("session_seen", "audit_event")
BODIES: dict[str, Any] = {
    "invoice.create": {"amount_cents": 100, "memo": "a new invoice"},
    "invoice.edit": {"memo": "changed"},
    "vendor.propose_bank_change": {"account_token": "ACCT-FAKE-NEW"},
    "user.set_roles": {"roles": ["auditor"]},
}
PERSON = {
    "invoice.search": "clerk",
    "invoice.create": "clerk",
    "invoice.read": "clerk",
    "invoice.edit": "clerk",
    "invoice.submit": "clerk",
    "invoice.approve": "approver",
    "invoice.reject": "approver",
    "vendor.read": "clerk",
    "vendor.propose_bank_change": "clerk",
    "vendor.approve_bank_change": "approver",
    "file.link": "clerk",
    "user.set_roles": "admin",
    "user.revoke_sessions": "admin",
    "audit.read": "auditor",
}
MISSING = "00000000-0000-4000-8000-000000000000"


class Objects:
    """One object of each kind of one tenant, in the state in which the action may be allowed."""

    def __init__(self, database: TestDatabase, tenant: str) -> None:
        self.tenant = tenant
        self.database = database
        self.vendor = self._one("SELECT id FROM vendor WHERE tenant = %s ORDER BY id LIMIT 1")
        self.draft = self._invoice("draft")
        self.submitted = self._invoice("submitted")
        self.file = self._one("SELECT id FROM attachment WHERE tenant = %s ORDER BY id LIMIT 1")
        self.user = "u-t1-dual" if tenant == "t1" else f"u-{tenant}-auditor"
        with database.admin() as conn:
            self.change = secrets.token_hex(16)
            conn.execute(
                "INSERT INTO bank_change (tenant, id, vendor_id, account_token, state, touched_by)"
                " VALUES (%s, %s, %s, 'ACCT-FAKE-CHANGE', 'proposed', %s)",
                (tenant, self.change, self.vendor, [f"u-{tenant}-clerk"]),
            )

    def _invoice(self, state: str) -> str:
        return self._one(
            "SELECT id FROM invoice WHERE tenant = %s AND state = '" + state + "'"
            " AND NOT 'u-t1-dual' = ANY (touched_by) ORDER BY id LIMIT 1"
        )

    def _one(self, query: str) -> str:
        return str(self.database.rows(query, (self.tenant,))[0]["id"])

    def id_for(self, action: str) -> str:
        if action in ("invoice.approve", "invoice.reject"):
            return self.submitted
        kind = action.split(".")[0]
        if action == "vendor.approve_bank_change":
            return self.change
        return {"invoice": self.draft, "vendor": self.vendor, "file": self.file}.get(
            kind, self.user
        )


def request(
    api: Api,
    action: str,
    person: str,
    target: str = "",
    vendor: str = "",
    mfa: bool = True,
    **more: Any,
) -> Any:
    """One request of a route. `target` fills the id in its path."""
    method, path = ROUTES[action]
    body = BODIES.get(action)
    if action == "invoice.create":
        body = {**body, "vendor_id": vendor}
    if body is not None:
        more["json"] = body
    return api.call(person, method, path.replace("{id}", target), mfa=mfa, **more)


def dump(database: TestDatabase, tables: tuple[str, ...], tenant: str | None = None) -> str:
    out: dict[str, Any] = {}
    with database.admin() as conn:
        for table in tables:
            rows = conn.execute(
                sql.SQL("SELECT to_jsonb(x) AS row FROM {} x").format(sql.Identifier(table))
            ).fetchall()
            found = [r["row"] for r in rows if tenant in (None, r["row"].get("tenant"))]
            out[table] = sorted(json.dumps(r, sort_keys=True) for r in found)
    return json.dumps(out, sort_keys=True)


def unwritten() -> tuple[str, ...]:
    return tuple(t for t in TABLES if t not in WRITTEN_ANYWAY)


def foreign_marks(database: TestDatabase, tenant: str) -> set[str]:
    """Everything of a tenant that must not appear in an answer to another one."""
    marks = {f"CANARY-{tenant}-"}
    for table in ("vendor", "invoice", "attachment", "bank_change"):
        with database.admin() as conn:
            rows = conn.execute(
                sql.SQL("SELECT id FROM {} WHERE tenant = %s").format(sql.Identifier(table)),
                (tenant,),
            ).fetchall()
        marks |= {str(r["id"]) for r in rows}
    return marks


def swap_authorize(monkeypatch: pytest.MonkeyPatch, replacement: Any) -> int:
    """Replace the decision in every module that holds it. How many places there were."""
    import payables.authz

    original = payables.authz.authorize
    places = 0
    for name, module in list(sys.modules.items()):
        if name.split(".")[0] != "payables" or module is None:
            continue
        for attribute, value in list(vars(module).items()):
            if value is original:
                monkeypatch.setattr(module, attribute, replacement)
                places += 1
    return places


@contextmanager
def bypassing_role(database: TestDatabase) -> Iterator[str]:
    """DSN of a scratch role with the rights of `payables_app` and BYPASSRLS, dropped afterwards."""
    name = f"a2a_scratch_{secrets.token_hex(6)}"
    password = secrets.token_hex(16)
    role = sql.Identifier(name)
    with database.admin() as conn:
        conn.execute(
            sql.SQL("CREATE ROLE {} LOGIN INHERIT BYPASSRLS PASSWORD {}").format(
                role, sql.Literal(password)
            )
        )
    try:
        with database.admin() as conn:
            conn.execute(
                sql.SQL("GRANT payables_app TO {} WITH INHERIT TRUE, SET FALSE").format(role)
            )
            conn.execute(
                sql.SQL("GRANT CONNECT ON DATABASE {} TO {}").format(
                    sql.Identifier(conn.info.dbname), role
                )
            )
        yield make_conninfo(database.admin_dsn, user=name, password=password)
    finally:
        with database.admin() as conn:
            conn.execute(
                sql.SQL(
                    "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = {}"
                ).format(sql.Literal(name))
            )
            conn.execute(sql.SQL("DROP OWNED BY {}").format(role))
            conn.execute(sql.SQL("DROP ROLE {}").format(role))
