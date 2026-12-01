"""The application in process on a real database, asked questions. Prints facts, judges nothing.

Imports only what the application image holds, so that the same file can be piped into the `api`
container of the lab (`docker compose exec -T api python - <question>`). Nothing listens.
"""

from __future__ import annotations

import json
import logging
import secrets
import sys
import tempfile
import time
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import psycopg
from psycopg.rows import dict_row

TENANTS = ("t1", "t2", "t3", "-")
OFFSET_PER_CALL = 3  # seconds a throwaway clock moves, so that a revocation is never "this second"


@dataclass
class App:
    app: Any
    issuer: Any
    client: Any
    dsn: str
    log_file: Path
    lab: bool
    moved: list[int] = field(default_factory=lambda: [0])

    def call(self, sub: str, route: str, object_id: str = "", mfa: bool = True, **more: Any) -> Any:
        """One request of a person with a token minted for it."""
        if not self.lab:
            self.moved[0] += OFFSET_PER_CALL
        return self.send(route, self.issuer.mint(sub, mfa=mfa), object_id, **more)

    def send(self, route: str, token: str | None, object_id: str = "", **more: Any) -> Any:
        method, _, path = route.partition(" ")
        headers = dict(more.pop("headers", {}))
        if token is not None:
            headers["Authorization"] = f"Bearer {token}"
        path = path.replace("{id}", object_id or "none")
        return self.client.request(method, path, headers=headers, **more)

    def rows(self, tenant: str, query: str, params: Any = ()) -> list[dict[str, Any]]:
        """Read as `payables_app`, with the tenant set for one transaction."""
        with psycopg.connect(self.dsn, row_factory=dict_row) as conn:
            conn.execute("SELECT set_config('app.tenant', %s, true)", (tenant,))
            return conn.execute(query, params).fetchall()

    def events(self, request_id: str) -> list[dict[str, Any]]:
        query = (
            "SELECT event FROM audit_event WHERE event->>'correlation_uid' = %s ORDER BY sequence"
        )
        found = [r["event"] for t in TENANTS for r in self.rows(t, query, (request_id,))]
        return sorted(found, key=lambda e: int(e["sequence"]))

    def routes(self) -> list[str]:
        """What the running application says it serves: its OpenAPI document."""
        paths = self.app.openapi()["paths"]
        return sorted(f"{m.upper()} {p}" for p, methods in paths.items() for m in methods)


@contextmanager
def running(
    dsn: str,
    folder: Path,
    *,
    lab: bool = False,
    pool_size: int = 8,
    before: Callable[[Any], None] | None = None,
) -> Iterator[App]:
    from starlette.testclient import TestClient

    from idp.issuer import Issuer
    from payables.app import create_app
    from payables.config import policy
    from payables.db import Pool
    from payables.door import Deps
    from payables.tokens import KeyStore

    moved = [0]

    def clock() -> int:
        return time.time_ns() // 1_000_000 + moved[0] * 1000

    issuer = Issuer(lambda: clock() // 1000)
    log = logging.Logger("payables.probe", logging.INFO)
    log_file = folder / "api.log"
    handler = logging.FileHandler(log_file, encoding="utf-8")
    log.addHandler(handler)
    pools = [Pool(dsn, clock, pool_size), Pool(dsn, clock, pool_size)]
    deps = Deps(
        pool=pools[0],
        door_pool=pools[1],
        keys=KeyStore(issuer.key_set),
        policy=policy(),
        hash_key=secrets.token_bytes(32),
        link_keys={"k1": secrets.token_bytes(32)},
        link_kid="k1",
        lab_key=None,
        clock=clock,
        log=log,
    )
    app = create_app(deps)
    if before is not None:
        before(app)
    try:
        with TestClient(app, client=("192.0.2.20", 50000), raise_server_exceptions=False) as client:
            client.headers["User-Agent"] = "assurance check"
            yield App(app, issuer, client, dsn, log_file, lab, moved)
    finally:
        for pool in pools:
            pool.close()
        handler.close()


def body_of(route: str, app: App | None = None, object_id: str = "") -> dict[str, Any]:
    """A well-formed request for a route of SPEC 5.5."""
    if route == "POST /v1/invoices":
        vendor = app.rows("t1", "SELECT id FROM vendor ORDER BY id LIMIT 1")[0]["id"] if app else ""
        return {"json": {"vendor_id": vendor or "v", "amount_cents": 100, "memo": "assurance"}}
    if route == "PATCH /v1/invoices/{id}":
        return {"json": {"amount_cents": 4321}}
    if route == "POST /v1/vendors/{id}/bank-changes":
        return {"json": {"account_token": "ACCT-FAKE-assurance"}}
    if route == "PUT /v1/users/{id}/roles":
        return {"json": {"roles": [object_id.rsplit("-", 1)[-1]] if object_id else ["clerk"]}}
    return {}


class Objects:
    """Fresh objects of each tenant in the state an action needs, made or taken once each."""

    def __init__(self, app: App) -> None:
        self.app = app
        self._used: set[str] = set()

    def take(self, tenant: str, kind: str, state: str | None, not_touched_by: str = "") -> str:
        if kind == "tenant":
            return ""
        if kind == "user":
            return f"u-{tenant}-auditor"
        if kind == "bank_change":
            vendor = self.take(tenant, "vendor", None)
            done = self.app.call(
                f"u-{tenant}-clerk", "POST /v1/vendors/{id}/bank-changes", vendor,
                json={"account_token": "ACCT-FAKE-assurance"},
            )  # fmt: skip
            return str(done.json().get("id", "none"))
        table = {"invoice": "invoice", "vendor": "vendor", "file": "attachment"}[kind]
        where, params = "true", {"tenant": tenant, "state": state, "person": not_touched_by}
        if kind == "invoice":
            where = "state = coalesce(%(state)s, state)"
        if state == "submitted":
            where += " AND NOT %(person)s = ANY (touched_by)"
        query = f"SELECT id FROM {table} WHERE tenant = %(tenant)s AND {where} ORDER BY id"  # noqa: S608
        for row in self.app.rows(tenant, query, params):
            if state is None:  # nothing that happens to it changes it
                return str(row["id"])
            if row["id"] not in self._used:
                self._used.add(row["id"])
                return str(row["id"])
        raise LookupError(f"no {kind} of {tenant} in state {state}")


Route = Mapping[str, Any]


def matrix(app: App, routes: Sequence[Route], people: Sequence[Any]) -> list[dict[str, Any]]:
    """14 routes, 13 people: own object, foreign object, a step-up without second factor."""
    objects = Objects(app)
    out = []
    for r in routes:
        for p in people:
            allowed = bool(set(r["roles"]) & set(p.roles))
            own = objects.take(p.tenant, r["kind"], r["state"], p.id if allowed else "")
            if r["kind"] == "user" and own == p.id:
                own = f"u-{p.tenant}-clerk"
            body = body_of(r["route"], app, own)
            if r["route"] == "POST /v1/invoices":
                body["json"]["vendor_id"] = objects.take(p.tenant, "vendor", None)
            got = app.call(p.id, r["route"], own, **body)
            fact = {"route": r["route"], "person": p.id, "status": got.status_code}
            out.append(fact | {"case": "own", "want": [200] if allowed else [403]})
            if r["kind"] != "tenant":
                other = "t2" if p.tenant == "t1" else "t1"
                foreign = objects.take(other, r["kind"], r["state"])
                got = app.call(p.id, r["route"], foreign, **body_of(r["route"], app, foreign))
                fact = {"route": r["route"], "person": p.id, "status": got.status_code}
                out.append(fact | {"case": "foreign", "want": [404]})
    for r in routes:
        if r["action"] in ("invoice.approve", "vendor.approve_bank_change", "user.set_roles"):
            person = f"u-t2-{r['roles'][0]}"
            own = objects.take("t2", r["kind"], r["state"], person)
            got = app.call(person, r["route"], own, mfa=False, **body_of(r["route"], app, own))
            fact = {"route": r["route"], "person": person, "status": got.status_code}
            out.append(fact | {"case": "no second factor", "want": [403]})
    return out


def deny_all(app: App, known: Sequence[str]) -> list[dict[str, Any]]:
    """Every route the application serves, asked by an auditor while nothing is allowed.

    The caller has replaced `authorize` before. A route that is not known gets an empty body.
    """
    objects = Objects(app)
    out = []
    for route in known:
        kind = next((k for k in ("invoices", "vendors", "files", "users") if f"/{k}/" in route), "")
        wanted = {"invoices": "invoice", "vendors": "vendor", "files": "file", "users": "user"}
        own = objects.take("t1", wanted.get(kind, "tenant"), None)
        got = app.call("u-t1-auditor", route, own, **body_of(route, app, own))
        out.append({"route": route, "status": got.status_code})
    return out


def decisions(app: App, routes: Sequence[Route]) -> list[dict[str, Any]]:
    """Each of the 14 routes allowed and refused, and the events each request left."""
    objects = Objects(app)
    out = []
    for r in routes:
        person = f"u-t1-{r['roles'][0]}"
        own = objects.take("t1", r["kind"], r["state"], person)
        foreign = objects.take("t2", r["kind"], r["state"]) if r["kind"] != "tenant" else ""
        refused_by = person if foreign else ("u-t1-admin" if "admin" not in r["roles"] else person)
        for want, who, target in (("allow", person, own), ("deny", refused_by, foreign)):
            got = app.call(who, r["route"], target, **body_of(r["route"], app, target))
            if app.lab and r["action"] == "user.revoke_sessions":
                time.sleep(2)  # the person revoked is asked again below, with a later token
            request = got.headers.get("x-request-id", "")
            out.append(
                {
                    "route": r["route"],
                    "action": r["action"],
                    "want": want,
                    "status": got.status_code,
                    "request": request,
                    "events": app.events(request),
                }
            )
    return out


def planted_secrets(app: App) -> dict[str, Any]:
    """Ten secrets in requests that succeed, fail and crash, and what they left in events."""
    made = {f"s{n}": f"PLANTED{secrets.token_hex(12)}" for n in range(1, 8)}
    good = app.issuer.mint("u-t1-clerk")
    foreign = app.issuer.mint("u-t1-clerk", audience="reports-api")
    refused = app.issuer.mint("u-t1-admin")
    made |= {"good": good, "foreign": foreign, "refused": refused}
    read = "GET /v1/invoices"
    asked = [
        app.send(read, good),
        app.send(read, foreign),
        app.send(read, refused),
        app.send(read, made["s1"]),
        app.send(read, None, headers={"Authorization": f"Basic {made['s2']}"}),
        _crashed(app, read, good, made["s3"]),
        app.send(read, good, headers={"X-Api-Key": made["s4"]}),
        app.send(
            "GET /v1/download", None,
            params={"kid": "k1", "tenant": "t1", "user": "u-t1-clerk", "file": "f",
                    "exp": "1", "mac": made["s5"]},
        ),
        app.send(
            "POST /v1/vendors/{id}/bank-changes", good,
            app.rows("t1", "SELECT id FROM vendor LIMIT 1")[0]["id"],
            json={"account_token": made["s6"]},
        ),
        app.send(
            "POST /v1/invoices", good,
            json={"vendor_id": "v", "amount_cents": 1, "memo": "m", "password": made["s7"]},
        ),
    ]  # fmt: skip
    texts = [json.dumps(app.events(a.headers.get("x-request-id", ""))) for a in asked]
    # Only the signature part of a token is a secret that nothing else contains.
    parts = {k: v.rsplit(".", 1)[-1] for k, v in made.items()}
    return {"secrets": parts, "events": texts, "log": app.log_file.read_text(encoding="utf-8")}


def _crashed(app: App, route: str, token: str, secret: str) -> Any:
    """A request whose handling raises an error with the secret in its message."""
    from payables import authz

    def crash(*_: Any) -> Any:
        raise RuntimeError(f"cannot decide for {secret}")

    kept = authz.authorize
    setattr(authz, "authorize", crash)  # noqa: B010 - another signature on purpose
    try:
        return app.send(route, token, headers={"Cookie": f"session={secret}"})
    finally:
        setattr(authz, "authorize", kept)  # noqa: B010


class Machine:
    """The steps of an invoice, by request. Answers True when the step was carried out."""

    def __init__(self, app: App) -> None:
        self.app = app
        self.vendor = app.rows("t1", "SELECT id FROM vendor ORDER BY id LIMIT 1")[0]["id"]

    def create(self, who: str) -> str:
        body = {"vendor_id": self.vendor, "amount_cents": 5, "memo": "assurance"}
        return str(self.app.call(who, "POST /v1/invoices", json=body).json()["id"])

    def step(self, who: str, name: str, item: str) -> bool:
        routes: dict[str, tuple[str, dict[str, Any]]] = {
            "edit": ("PATCH /v1/invoices/{id}", {"json": {"amount_cents": 7}}),
            "edit state": (
                "PATCH /v1/invoices/{id}",
                {"json": {"amount_cents": 7, "state": "submitted", "touched_by": []}},
            ),
            "submit": ("POST /v1/invoices/{id}/submit", {}),
            "approve": ("POST /v1/invoices/{id}/approve", {}),
            "reject": ("POST /v1/invoices/{id}/reject", {}),
        }
        route, more = routes[name]
        return bool(self.app.call(who, route, item, **more).status_code == 200)

    def propose(self, who: str) -> str:
        route, body = "POST /v1/vendors/{id}/bank-changes", {"account_token": "ACCT-FAKE-a"}
        return str(self.app.call(who, route, self.vendor, json=body).json()["id"])

    def approve_change(self, who: str, item: str) -> bool:
        route = "POST /v1/bank-changes/{id}/approve"
        return bool(self.app.call(who, route, item).status_code == 200)


def revocation(app: App) -> dict[str, int]:
    """Status of requests with a token that is older than a revocation, and with a removed role."""
    route = "GET /v1/invoices"
    old = app.issuer.mint("u-t3-clerk")
    out = {"before": app.send(route, old).status_code}
    if app.lab:
        time.sleep(2)
    app.moved[0] += 5
    done = app.call("u-t3-admin", "POST /v1/users/{id}/revoke-sessions", "u-t3-clerk")
    out |= {"revoke": done.status_code, "old token": app.send(route, old).status_code}
    app.moved[0] += 5
    out["new token"] = app.call("u-t3-clerk", route).status_code
    token = app.issuer.mint("u-t3-clerk")
    roles: dict[str, Any] = {"json": {"roles": ["auditor"]}}
    app.call("u-t3-admin", "PUT /v1/users/{id}/roles", "u-t3-clerk", **roles)
    body = body_of("POST /v1/invoices")
    out["removed role"] = app.send("POST /v1/invoices", token, **body).status_code
    back: dict[str, Any] = {"json": {"roles": ["clerk"]}}
    app.call("u-t3-admin", "PUT /v1/users/{id}/roles", "u-t3-clerk", **back)
    return out


def one_connection(app: App) -> list[dict[str, Any]]:
    """Two tenants in turn on one connection: what a list of one shows of the other."""
    out = []
    pairs = [("t1", "t2"), ("t2", "t1"), ("t3", "t2"), ("t1", "t3")]
    for first, second in pairs:
        app.call(f"u-{first}-auditor", "GET /v1/invoices")
        got = app.call(f"u-{second}-clerk", "GET /v1/invoices")
        text = got.text
        foreign = [t for t in ("t1", "t2", "t3") if t != second and f"CANARY-{t}-" in text]
        own = f"CANARY-{second}-" in text
        out.append({"first": first, "second": second, "foreign": foreign, "own": own})
    return out


def rule_events(app: App) -> dict[str, list[dict[str, Any]]]:
    """Attacks and look-alikes that can be carried out on the fixed build, and their events.

    R01: one person is refused six objects of other tenants; a person who is refused two of them.
    R08: one token used from two clients; one token used twice from one.
    """
    read, search = "GET /v1/invoices/{id}", "GET /v1/invoices"
    foreign = [r["id"] for r in app.rows("t1", "SELECT id FROM invoice ORDER BY id LIMIT 6")]
    asked = {
        "R01.tp": [app.call("u-t2-clerk", read, i) for i in foreign],
        "R01.tn": [app.call("u-t3-clerk", read, i) for i in foreign[:2]],
    }
    asked["R01.tn"] += [app.call("u-t1-auditor", read, i) for i in foreign]
    token, other = app.issuer.mint("u-t2-auditor"), app.issuer.mint("u-t3-auditor")
    asked["R08.tp"] = [
        app.send(search, token, headers={"User-Agent": name}) for name in ("one", "two")
    ]
    asked["R08.tn"] = [app.send(search, other, headers={"User-Agent": "one"}) for _ in range(2)]
    return {
        name: [e for a in answers for e in app.events(a.headers.get("x-request-id", ""))]
        for name, answers in asked.items()
    }


def main(argv: Sequence[str]) -> int:
    """`python - <question>` inside the `api` container of the lab; routes come as JSON argument."""
    from payables import config

    question, routes = argv[0], json.loads(argv[1])
    dsn = config.database_dsn("payables_app")
    with tempfile.TemporaryDirectory() as folder:
        size = 1 if question == "one_connection" else 4
        with running(dsn, Path(folder), lab=True, pool_size=size) as app:
            answers: dict[str, Callable[[], Any]] = {
                "decisions": lambda: decisions(app, routes),
                "secrets": lambda: planted_secrets(app),
                "one_connection": lambda: one_connection(app),
                "rule_events": lambda: rule_events(app),
            }
            print(json.dumps(answers[question]()))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
