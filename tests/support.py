"""Shared helpers for the tests: skipping files of missing modules, databases, the API in process.

    needs("payables/authz.py")          skip this test file until the module exists (TESTING 1)
    fixture `database`                  a seeded database of its own, dropped afterwards
    fixture `api`                       the API in process on that database, nothing listens

`api.call("u-t1-clerk", "GET", "/v1/invoices")` mints a token and sends it; `api.events()` returns
the stored events in order. The clock of `api` is real time unless `api.freeze(seconds)` is called.
"""

from __future__ import annotations

import logging
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import psycopg
import pytest
from fastapi import FastAPI
from psycopg import Connection
from psycopg.rows import dict_row

from migrations.apply import role_dsn

ROOT = Path(__file__).resolve().parents[1]
HASH_KEY = bytes(range(32))
LINK_KEY = bytes(range(32))


def needs(*paths: str) -> None:
    """Skip the calling test file with one line until every named file exists (TESTING 1).

    Only a missing file skips. A file that exists and does not import is an error, so a
    half-finished module turns the run red.
    """
    missing = [p for p in paths if not (ROOT / p).exists()]
    if missing:
        pytest.skip(f"not built yet: {', '.join(missing)}", allow_module_level=True)


@dataclass(frozen=True)
class TestDatabase:
    """A database of its own on the server that tests may use."""

    __test__ = False
    admin_dsn: str
    passwords: dict[str, str]

    def dsn(self, role: str) -> str:
        return role_dsn(self.admin_dsn, role, self.passwords[role])

    @contextmanager
    def admin(self) -> Iterator[Connection[Any]]:
        """The bootstrap superuser, rows as dictionaries, each statement its own transaction."""
        with psycopg.connect(self.admin_dsn, autocommit=True, row_factory=dict_row) as conn:
            yield conn

    @contextmanager
    def role(self, role: str) -> Iterator[Connection[Any]]:
        with psycopg.connect(self.dsn(role), row_factory=dict_row) as conn:
            yield conn

    def rows(self, query: str, params: Any = ()) -> list[dict[str, Any]]:
        with self.admin() as conn:
            return conn.execute(query, params).fetchall()


@dataclass
class Api:
    """The API in process. `send` is a raw request, `call` one with a fresh token of a person."""

    app: FastAPI
    issuer: Any
    client: Any
    database: TestDatabase
    log_file: Path
    deps: Any
    now_ms: list[int] = field(default_factory=list)

    def freeze(self, seconds: int) -> None:
        self.now_ms[:] = [seconds * 1000]

    def token(self, sub: str, mfa: bool = True, **more: Any) -> str:
        return str(self.issuer.mint(sub, mfa=mfa, **more))

    def send(self, method: str, path: str, token: str | None = None, **more: Any) -> Any:
        headers = dict(more.pop("headers", {}))
        if token is not None:
            headers["Authorization"] = f"Bearer {token}"
        return self.client.request(method, path, headers=headers, **more)

    def call(self, sub: str, method: str, path: str, mfa: bool = True, **more: Any) -> Any:
        return self.send(method, path, self.token(sub, mfa), **more)

    def events(self, *names: str) -> list[dict[str, Any]]:
        rows = self.database.rows("SELECT event FROM audit_event ORDER BY sequence")
        found = [r["event"] for r in rows]
        return [e for e in found if e["activity_name"] in names] if names else found

    def log_text(self) -> str:
        return self.log_file.read_text()


@contextmanager
def running_api(database: TestDatabase, log_dir: Path, **changes: Any) -> Iterator[Api]:
    """Build the API on `database`. `changes` replaces fields of `payables.door.Deps`.

    `dsn` in `changes` connects as another role than `payables_app`.
    """
    from starlette.testclient import TestClient

    from idp.issuer import Issuer
    from payables.app import create_app
    from payables.config import policy
    from payables.db import Pool
    from payables.door import Deps
    from payables.tokens import KeyStore

    frozen: list[int] = []

    def clock() -> int:
        return frozen[0] if frozen else time.time_ns() // 1_000_000

    issuer = Issuer(lambda: clock() // 1000)
    dsn = changes.pop("dsn", None) or database.dsn("payables_app")
    pools = Pool(dsn, clock), Pool(dsn, clock)
    log = logging.Logger("payables.test")
    log_file = log_dir / "api.log"
    handler = logging.FileHandler(log_file)
    log.addHandler(handler)
    values: dict[str, Any] = {
        "pool": pools[0],
        "door_pool": pools[1],
        "keys": KeyStore(issuer.key_set),
        "policy": policy(),
        "hash_key": HASH_KEY,
        "link_keys": {"k1": LINK_KEY},
        "link_kid": "k1",
        "lab_key": None,
        "clock": clock,
        "log": log,
    }
    deps = Deps(**(values | changes))
    app = create_app(deps)
    try:
        with TestClient(app, client=("192.0.2.10", 50000)) as client:
            client.headers["User-Agent"] = "Mozilla/5.0 (test)"
            yield Api(app, issuer, client, database, log_file, deps, frozen)
    finally:
        for pool in pools:
            pool.close()
        handler.close()
