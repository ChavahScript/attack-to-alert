"""The 14 protected routes (SPEC 5.5) and the public ones.

Each protected route opens the tenant's transaction, loads the object, calls `check()` once, and
only then acts. A list is read first, because its decision event names the owners of its rows.
"""

from __future__ import annotations

import uuid
from typing import Annotated, Any
from urllib.parse import urlencode

from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import PlainTextResponse
from psycopg.errors import ForeignKeyViolation

from payables import models as m
from payables.authz import Principal, Resource
from payables.challenge import challenge_answer, valid_nonce
from payables.db import Row, Tx
from payables.door import Call, Deps, change, check, invalid, not_found
from payables.files import LINK_LIFE, link_mac, link_valid
from payables.sessions import recent_sessions, revoke_sessions


def current_call(request: Request) -> Call:
    call: Call = request.scope["a2a.call"]
    return call


CallDep = Annotated[Call, Depends(current_call)]
ERRORS: dict[int | str, dict[str, Any]] = {
    status: {"model": m.Error} for status in (401, 403, 404, 409, 422, 500)
}
router = APIRouter(responses=ERRORS)


def _resource(kind: str, object_id: str, owner: str, row: Row | None, **more: Any) -> Resource:
    """What `authorize()` is asked about: the real owner, the rest from the visible row."""
    state = row.get("state", "") if row else ""
    touched = frozenset(row.get("touched_by", ())) if row else frozenset()
    return Resource(kind, owner, id=object_id, state=state, touched_by=touched, **more)


def _load(tx: Tx, kind: str, object_id: str, **more: Any) -> tuple[Resource, Row | None]:
    owner, row = tx.load(kind, object_id)
    return _resource(kind, object_id, owner, row, **more), row


def _found(row: Row | None) -> Row:
    if row is None:
        raise not_found()
    return row


def _touched(row: Row, principal: Principal) -> list[str]:
    return sorted({*row["touched_by"], principal.user})


@router.get("/v1/invoices", response_model=m.InvoicePage)
def search_invoices(call: CallDep, q: m.Search = "", page: m.Page = 1) -> Any:
    with call.transaction() as tx:
        rows = tx.listing("invoice", "strpos(memo, %(q)s) > 0", {"q": q}, "id", page)
        resource = Resource("tenant", tx.tenant, id=tx.tenant)
        check(call.principal, "invoice.search", resource, tx, rows=rows)
        return {"items": rows, "page": page}


@router.post("/v1/invoices", response_model=m.Invoice)
def create_invoice(call: CallDep, body: m.InvoiceCreate) -> Any:
    invoice_id = str(uuid.uuid4())
    with call.transaction() as tx:
        check(call.principal, "invoice.create", Resource("tenant", tx.tenant, id=invoice_id), tx)
        try:
            with tx.conn.transaction():
                return tx.one(
                    "INSERT INTO invoice"
                    " (tenant, id, vendor_id, amount_cents, memo, state, touched_by)"
                    " VALUES (%s, %s, %s, %s, %s, 'draft', %s) RETURNING *",
                    (
                        tx.tenant,
                        invoice_id,
                        body.vendor_id,
                        body.amount_cents,
                        body.memo,
                        [call.principal.user],
                    ),
                )
        except ForeignKeyViolation:
            raise invalid() from None


@router.get("/v1/invoices/{id}", response_model=m.Invoice)
def read_invoice(call: CallDep, id: m.ObjectId) -> Any:
    with call.transaction() as tx:
        resource, row = _load(tx, "invoice", id)
        check(call.principal, "invoice.read", resource, tx)
        return _found(row)


@router.patch("/v1/invoices/{id}", response_model=m.Invoice)
def edit_invoice(call: CallDep, id: m.ObjectId, body: m.InvoiceEdit) -> Any:
    wanted = body.model_dump(exclude_none=True)
    with call.transaction() as tx:
        resource, row = _load(tx, "invoice", id)
        check(call.principal, "invoice.edit", resource, tx, changed=sorted(wanted))
        row = _found(row)
        new = {
            "amount_cents": row["amount_cents"],
            "memo": row["memo"],
            "state": row["state"],
            "touched_by": _touched(row, call.principal),
            **wanted,
        }
        return change(
            tx,
            "UPDATE invoice SET amount_cents = %(amount_cents)s, memo = %(memo)s,"
            " state = %(state)s, touched_by = %(touched_by)s, version = version + 1"
            " WHERE tenant = %(tenant)s AND id = %(id)s AND state = 'draft'"
            " AND version = %(version)s RETURNING *",
            {**new, "tenant": row["tenant"], "id": id, "version": row["version"]},
        )


@router.post("/v1/invoices/{id}/submit", response_model=m.Invoice)
def submit_invoice(call: CallDep, id: m.ObjectId) -> Any:
    with call.transaction() as tx:
        resource, row = _load(tx, "invoice", id)
        check(call.principal, "invoice.submit", resource, tx)
        row = _found(row)
        return change(
            tx,
            "UPDATE invoice SET state = 'submitted', touched_by = %s, version = version + 1"
            " WHERE tenant = %s AND id = %s AND state = 'draft' AND version = %s RETURNING *",
            (_touched(row, call.principal), row["tenant"], id, row["version"]),
        )


@router.post("/v1/invoices/{id}/approve", response_model=m.Invoice)
def approve_invoice(call: CallDep, id: m.ObjectId) -> Any:
    with call.transaction() as tx:
        resource, row = _load(tx, "invoice", id)
        check(call.principal, "invoice.approve", resource, tx)
        row = _found(row)
        return change(
            tx,
            "UPDATE invoice SET state = 'approved', approved_by = %(user)s, version = version + 1"
            " WHERE tenant = %(tenant)s AND id = %(id)s AND state = 'submitted'"
            " AND version = %(version)s AND NOT (%(user)s = ANY (touched_by)) RETURNING *",
            {
                "user": call.principal.user,
                "tenant": row["tenant"],
                "id": id,
                "version": row["version"],
            },
        )


@router.post("/v1/invoices/{id}/reject", response_model=m.Invoice)
def reject_invoice(call: CallDep, id: m.ObjectId) -> Any:
    with call.transaction() as tx:
        resource, row = _load(tx, "invoice", id)
        check(call.principal, "invoice.reject", resource, tx)
        row = _found(row)
        return change(
            tx,
            "UPDATE invoice SET state = 'rejected', version = version + 1"
            " WHERE tenant = %s AND id = %s AND state = 'submitted' AND version = %s RETURNING *",
            (row["tenant"], id, row["version"]),
        )


@router.get("/v1/vendors/{id}", response_model=m.Vendor)
def read_vendor(call: CallDep, id: m.ObjectId) -> Any:
    with call.transaction() as tx:
        resource, row = _load(tx, "vendor", id)
        check(call.principal, "vendor.read", resource, tx)
        return _found(row)


@router.post("/v1/vendors/{id}/bank-changes", response_model=m.BankChange)
def propose_bank_change(call: CallDep, id: m.ObjectId, body: m.BankChangeCreate) -> Any:
    with call.transaction() as tx:
        resource, row = _load(tx, "vendor", id)
        check(call.principal, "vendor.propose_bank_change", resource, tx)
        row = _found(row)
        return tx.one(
            "INSERT INTO bank_change (tenant, id, vendor_id, account_token, state, touched_by)"
            " VALUES (%s, %s, %s, %s, 'proposed', %s) RETURNING *",
            (
                row["tenant"],
                str(uuid.uuid4()),
                id,
                body.account_token,
                [call.principal.user],
            ),
        )


@router.post("/v1/bank-changes/{id}/approve", response_model=m.BankChange)
def approve_bank_change(call: CallDep, id: m.ObjectId) -> Any:
    with call.transaction() as tx:
        resource, row = _load(tx, "bank_change", id)
        check(call.principal, "vendor.approve_bank_change", resource, tx)
        row = _found(row)
        done = change(
            tx,
            "UPDATE bank_change SET state = 'approved', approved_by = %(user)s"
            " WHERE tenant = %(tenant)s AND id = %(id)s AND state = 'proposed'"
            " AND NOT (%(user)s = ANY (touched_by)) RETURNING *",
            {"user": call.principal.user, "tenant": row["tenant"], "id": id},
        )
        change(
            tx,
            "UPDATE vendor SET account_token = %s WHERE tenant = %s AND id = %s RETURNING id",
            (done["account_token"], done["tenant"], done["vendor_id"]),
        )
        return done


@router.post("/v1/files/{id}/link", response_model=m.Link)
def link_file(call: CallDep, id: m.ObjectId) -> Any:
    deps = call.deps
    expires_at = deps.now() + LINK_LIFE
    with call.transaction() as tx:
        resource, row = _load(tx, "file", id)
        check(call.principal, "file.link", resource, tx)
        row = _found(row)
        tenant, user, kid = row["tenant"], call.principal.user, deps.link_kid
        tx.conn.execute(
            "INSERT INTO link_issue (tenant, id, user_id, file_id, expires_at)"
            " VALUES (%s, %s, %s, %s, %s)",
            (tenant, str(uuid.uuid4()), user, id, expires_at),
        )
    mac = link_mac(deps.link_keys[kid], kid, tenant, user, id, expires_at)
    query = {"kid": kid, "tenant": tenant, "user": user, "file": id, "exp": expires_at, "mac": mac}
    return {"url": f"/v1/download?{urlencode(query)}", "expires_at": expires_at}


@router.put("/v1/users/{id}/roles", response_model=m.UserRoles)
def set_roles(call: CallDep, id: m.ObjectId, body: m.RolesSet) -> Any:
    with call.transaction() as tx:
        resource, row = _load(tx, "user", id, subject=id)
        check(call.principal, "user.set_roles", resource, tx, changed=sorted(body.roles))
        row = _found(row)
        return change(
            tx,
            "UPDATE app_user SET roles = %s WHERE tenant = %s AND id = %s RETURNING id, roles",
            (sorted(body.roles), row["tenant"], id),
        )


@router.post("/v1/users/{id}/revoke-sessions", response_model=m.Revoked)
def revoke_user_sessions(call: CallDep, id: m.ObjectId) -> Any:
    now = call.deps.now()
    with call.transaction() as tx:
        resource, row = _load(tx, "user", id, subject=id)
        check(call.principal, "user.revoke_sessions", resource, tx)
        row = _found(row)
        if not revoke_sessions(tx.conn, row["tenant"], id, now):
            raise not_found()
        sessions = recent_sessions(tx.conn, row["tenant"], id, now)
        for uid in sessions:
            tx.append(
                call.event(
                    "session.revoked",
                    session_uid=uid,
                    resource_type="user",
                    resource_uid=id,
                    resource_tenant_uid=row["tenant"],
                )
            )
        return {"id": id, "sessions": len([s for s in sessions if s])}


@router.get("/v1/audit", response_model=m.AuditPage)
def read_audit(call: CallDep, page: m.Page = 1) -> Any:
    with call.transaction() as tx:
        rows = tx.listing("audit_event", "true", {}, "sequence DESC", page)
        resource = Resource("tenant", tx.tenant, id=tx.tenant)
        check(call.principal, "audit.read", resource, tx, rows=rows)
        return {"items": [row["event"] for row in rows], "page": page}


PROTECTED = len(router.routes)
public = APIRouter(responses={s: {"model": m.Error} for s in (404, 422, 500)})


@public.get("/healthz", response_model=m.Health)
def healthz() -> Any:
    return {"status": "ok"}


LinkText = Annotated[m.Text, Query(max_length=100)]


@public.get("/v1/download", response_class=PlainTextResponse)
def download(
    call: CallDep,
    kid: LinkText,
    tenant: LinkText,
    user: LinkText,
    file: LinkText,
    exp: LinkText,
    mac: LinkText,
) -> Any:
    deps = call.deps
    good = link_valid(
        deps.link_keys, deps.now(), kid=kid, tenant=tenant, user=user, file=file, exp=exp, mac=mac
    )
    with call.transaction(tenant if good else None) as tx:
        row = None
        if good:
            row = tx.one("SELECT * FROM attachment WHERE tenant = %s AND id = %s", (tenant, file))
        who = {"actor_uid": user, "actor_type": "User", "actor_tenant_uid": tenant} if good else {}
        tx.append(
            call.event(
                "link.use",
                **who,
                status="Success" if row else "Failure",
                status_code="200" if row else "404",
                resource_type="file",
                resource_uid=file,
                resource_tenant_uid=row["tenant"] if row else "-",
                count=1 if row else 0,
            )
        )
        if row is None:
            raise not_found()
        call.count = 1
        return PlainTextResponse(row["text"])


def lab_router(lab_key: bytes) -> APIRouter:
    """The challenge route, which exists only where the lab key is mounted (SPEC 3.5)."""
    lab = APIRouter()

    @lab.get("/lab/challenge", response_class=PlainTextResponse)
    def challenge(n: Annotated[str, Query(max_length=32)]) -> Any:
        if not valid_nonce(n):
            raise invalid()
        return PlainTextResponse(challenge_answer(lab_key, n))

    return lab


def all_routers(deps: Deps) -> list[APIRouter]:
    return [router, public, *([lab_router(deps.lab_key)] if deps.lab_key else [])]
