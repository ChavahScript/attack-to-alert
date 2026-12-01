"""One door for every request (SPEC 5.6, 5.7): who is calling, `check()`, and the answer.

`check()` is the only caller of `authorize()`. It writes the decision event: an allow into the
route's own transaction, a refusal into a transaction of its own.
"""

from __future__ import annotations

import base64
import json
import logging
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any

from payables import authz, tokens
from payables.authz import Principal, Resource
from payables.db import Pool, Row, Tx
from payables.events import (
    NO_TENANT,
    Event,
    client_uid,
    joined_tenants,
    make_event,
    session_uid,
)
from payables.sessions import note_session, session_valid

UNAUTHENTICATED = (401, "unauthenticated")
ANSWERS: Mapping[str, tuple[int, str]] = {
    "missing_identity": UNAUTHENTICATED,
    "session_revoked": UNAUTHENTICATED,
    "other_tenant": (404, "not_found"),
    "state": (409, "conflict"),
    "mfa_required": (403, "step_up"),
}
FORBIDDEN = (403, "forbidden")

# Reasons of SPEC 6.3 that are given before the signature has been checked. The payload of a token
# refused for one of them is not looked at. `malformed` can come later too and is treated alike.
_BEFORE_SIGNATURE = frozenset(
    {"too_large", "malformed", "alg", "crit", "typ", "unknown_key", "signature"}
)
_LONGEST_CLAIM = 100


@dataclass(frozen=True)
class Deps:
    """Everything the API needs from outside. Nothing here is global."""

    pool: Pool  # routes
    door_pool: Pool  # token step and http.request; never shared with a route
    keys: tokens.KeySource
    policy: tokens.Policy
    hash_key: bytes
    link_keys: Mapping[str, bytes]
    link_kid: str
    lab_key: bytes | None
    clock: Callable[[], int]  # milliseconds
    log: logging.Logger

    def now(self) -> int:
        return self.clock() // 1000


@dataclass(frozen=True)
class Caller:
    """A person with an accepted token, as the database knows them at this moment."""

    principal: Principal
    session_uid: str

    @property
    def tenant(self) -> str:
        return self.principal.tenant or NO_TENANT


@dataclass
class Call:
    """One request. Made by the middleware, seen by the route."""

    deps: Deps
    request_id: str
    src_ip: str
    client: str
    caller: Caller | None = None
    count: int = 0
    last_time: int = 0
    unmapped: dict[str, Any] = field(default_factory=dict)

    @property
    def principal(self) -> Principal:
        if self.caller is None:
            raise Refused("missing_identity")
        return self.caller.principal

    @contextmanager
    def transaction(self, tenant: str | None = None) -> Iterator[Tx]:
        """The tenant helper: the caller's tenant, for one transaction."""
        with self._transaction(self.deps.pool, tenant) as tx:
            try:
                yield tx
            except Answer:
                # The decision stands; the request cannot be carried out.
                tx.commit()
                raise

    @contextmanager
    def door_transaction(self) -> Iterator[Tx]:
        """The same for the door's own events."""
        with self._transaction(self.deps.door_pool, None) as tx:
            yield tx

    @contextmanager
    def _transaction(self, pool: Pool, tenant: str | None) -> Iterator[Tx]:
        own = self.caller.tenant if self.caller else NO_TENANT
        user = self.caller.principal.user if self.caller else ""
        with pool.transaction(tenant or own, user) as tx:
            tx.call = self
            try:
                yield tx
            finally:
                self.last_time = max(self.last_time, tx.last_time)

    def event(self, activity_name: str, **fields: Any) -> Event:
        """An event that names this request and its caller."""
        base: dict[str, Any] = {
            "time": self.deps.clock(),
            "src_ip": self.src_ip,
            "client": self.client,
            "correlation_uid": self.request_id,
        }
        if self.caller is not None:
            principal = self.caller.principal
            base |= {
                "actor_uid": principal.user,
                "actor_type": "User" if principal.user else "Unknown",
                "actor_roles": sorted(principal.roles),
                "actor_tenant_uid": self.caller.tenant,
                "session_uid": self.caller.session_uid,
            }
        return make_event(activity_name, **(base | fields))


class Refused(Exception):
    """`authorize()` said no. The reason goes to the event and nowhere else."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.status, self.code = ANSWERS.get(reason, FORBIDDEN)


class Answer(Exception):
    """Allowed, and still not possible: the object is not visible, or the input does not fit."""

    def __init__(self, status: int, code: str) -> None:
        super().__init__(code)
        self.status, self.code = status, code


def not_found() -> Answer:
    return Answer(404, "not_found")


def invalid() -> Answer:
    return Answer(422, "invalid")


def check(
    principal: Principal,
    action: str,
    resource: Resource,
    tx: Tx,
    rows: Sequence[Row] | None = None,
    count: int = 1,
    changed: Sequence[str] = (),
) -> None:
    """Ask `authorize()`, record the decision, and raise the answer of a refusal.

    `rows` are the rows of a list, whose owners the event names. `count` is the number of rows in
    the answer.
    """
    decision = authz.authorize(principal, action, resource)
    owner = resource.tenant
    if rows is not None and decision.allow:
        owner, count = joined_tenants((r["tenant"] for r in rows), resource.tenant), len(rows)
    event = tx.call.event(
        action,
        status="Success",
        status_code="200",
        status_detail=decision.reason,
        decision="allow",
        resource_type=resource.kind,
        resource_uid=resource.id,
        resource_tenant_uid=owner,
        count=count,
        unmapped={"changed": list(changed)} if changed else {},
    )
    tx.decided = event
    if not decision.allow:
        refuse(tx, decision.reason)
    if decision.needs_human:
        raise NotImplementedError("confirmations belong to module B")
    tx.append(event)
    tx.call.count = count


def refuse(tx: Tx, reason: str) -> None:
    """Undo the transaction, leave one deny event, and raise the answer."""
    refused = Refused(reason)
    if tx.decided is None:
        raise RuntimeError("no decision was asked for")
    tx.restart()
    tx.append(
        tx.decided
        | {
            "status": "Failure",
            "status_code": str(refused.status),
            "status_detail": reason,
            "decision": "deny",
            "count": 0,
        }
    )
    tx.commit()
    tx.call.count = 0
    raise refused


def change(tx: Tx, query: str, params: Any) -> Row:
    """A write whose statement repeats its conditions. No row changed means a lost race."""
    row = tx.one(query, params)
    if row is None:
        refuse(tx, "state")
    assert row is not None
    return row


def authenticate(call: Call, authorization: Sequence[str]) -> None:
    """The token step: verify, look the caller up, note the session, record the outcome."""
    if not authorization:
        return
    token = _bearer(authorization)
    if token is None:
        return
    deps = call.deps
    result = tokens.verify(token, deps.now(), deps.keys, deps.policy)
    if isinstance(result, tokens.Rejected):
        seen = {} if result.reason in _BEFORE_SIGNATURE else _seen(deps, token)
        with call.door_transaction() as tx:
            tx.append(
                call.event(
                    "auth.reject",
                    status="Failure",
                    status_code="401",
                    status_detail=result.reason,
                    unmapped=seen,
                )
            )
        return
    with deps.door_pool.connection() as conn:
        found = conn.execute("SELECT * FROM who(%s)", (result.sub,)).fetchone()
        conn.commit()
    call.caller = _caller(deps, result, found)
    with call.door_transaction() as tx:
        if found is not None:
            uid, user = call.caller.session_uid, call.principal.user
            note_session(tx.conn, tx.tenant, user, uid, result.iat, deps.now())
        tx.append(call.event("auth.accept", unmapped=_seen(deps, token)))


def _caller(deps: Deps, token: tokens.Verified, found: Row | None) -> Caller:
    uid = session_uid(deps.hash_key, token.jti)
    if found is None:
        return Caller(Principal(user="", tenant=""), uid)
    valid = session_valid(found["disabled"], token.iat, found["sessions_valid_after"])
    principal = Principal(
        user=found["user_id"],
        tenant=found["tenant"],
        roles=frozenset(found["roles"]),
        mfa=token.mfa,
        session_ok=valid,
    )
    return Caller(principal, uid)


def _bearer(values: Sequence[str]) -> str | None:
    """The token, "" if the header is there but unusable, None if it is another scheme."""
    if len(values) > 1:
        return ""
    scheme, _, token = values[0].partition(" ")
    return token.strip() if scheme.lower() == "bearer" else None


def _seen(deps: Deps, token: str) -> dict[str, Any]:
    """Audience and client of a token whose signature was checked (SPEC 9.2)."""
    part = token.split(".")[1]
    claims = json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))
    audience, client = claims.get("aud"), claims.get("azp")
    named = audience if isinstance(audience, list) else [audience]
    texts = sorted(a for a in named if isinstance(a, str))
    ours = deps.policy.audience in texts
    return {
        "token_audience": deps.policy.audience if ours else _short(",".join(texts)),
        "token_client": _short(client) if isinstance(client, str) else "",
    }


def _short(text: str) -> str:
    return text.encode("utf-8", "replace").decode("utf-8")[:_LONGEST_CLAIM]


def user_agent_uid(deps: Deps, value: str | None) -> str:
    return client_uid(deps.hash_key, value) if value is not None else ""
