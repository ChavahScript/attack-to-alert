"""Connections and the tenant helper (SPEC 5.4, 5.6).

`Pool.transaction()` is the only way to a connection: it sets the tenant for the transaction and for
nothing longer. Lists also name the tenant in their WHERE, so that they stay isolated when row
security is off.
"""

from __future__ import annotations

import queue
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from typing import Any

import psycopg
from psycopg import Connection, sql
from psycopg.rows import DictRow, dict_row

from payables import audit
from payables.events import NO_TENANT, Event

Row = dict[str, Any]
_TABLE = {
    "invoice": "invoice",
    "vendor": "vendor",
    "bank_change": "bank_change",
    "file": "attachment",
    "user": "app_user",
}
PAGE = 50


class Tx:
    """One transaction of one tenant."""

    def __init__(
        self, conn: Connection[DictRow], tenant: str, user: str, clock: Callable[[], int]
    ) -> None:
        self.conn = conn
        self.tenant = tenant
        self.user = user
        self.last_time = 0
        self.call: Any = None  # the request, set by Call.transaction()
        self.decided: Event | None = None
        self._clock = clock
        self._begin()

    def _begin(self) -> None:
        self.conn.execute("SELECT set_config('app.tenant', %s, true)", (self.tenant,))

    def restart(self) -> None:
        """Undo everything so far and go on in a new transaction of the same tenant."""
        self.conn.rollback()
        self._begin()

    def commit(self) -> None:
        self.conn.commit()

    def append(self, event: Event) -> None:
        self.last_time = audit.append(self.conn, self.tenant, self._clock, event)["time"]

    def one(self, query: str, params: Any = ()) -> Row | None:
        return self.conn.execute(query, params).fetchone()

    def owner_of(self, kind: str, object_id: str) -> str:
        row = self.one("SELECT owner_of(%s, %s) AS owner", (kind, object_id))
        return (row and row["owner"]) or NO_TENANT

    def load(self, kind: str, object_id: str) -> tuple[str, Row | None]:
        """The owner of an object, and its row if this transaction can see it."""
        query = sql.SQL("SELECT * FROM {} WHERE id = %s ORDER BY (tenant = %s) DESC LIMIT 1")
        row = self.conn.execute(
            query.format(sql.Identifier(_TABLE[kind])), (object_id, self.tenant)
        ).fetchone()
        return self.owner_of(kind, object_id), row

    def listing(
        self, table: str, where: str, params: dict[str, Any], order: str, page: int = 1
    ) -> list[Row]:
        """One page of the caller's own rows that fit `where`."""
        query = sql.SQL(
            "SELECT * FROM {} WHERE tenant = %(tenant)s AND ({}) ORDER BY {}"
            " LIMIT %(limit)s OFFSET %(offset)s"
        ).format(sql.Identifier(table), sql.SQL(where), sql.SQL(order))
        values = {**params, "tenant": self.tenant, "limit": PAGE, "offset": (page - 1) * PAGE}
        return self.conn.execute(query, values).fetchall()


class Pool:
    """A few connections that are used again, last used first."""

    def __init__(self, dsn: str, clock: Callable[[], int], size: int = 8) -> None:
        self._dsn = dsn
        self._clock = clock
        self._free: queue.LifoQueue[Connection[DictRow] | None] = queue.LifoQueue()
        for _ in range(size):
            self._free.put(None)

    @contextmanager
    def connection(self) -> Iterator[Connection[DictRow]]:
        """A bare connection. Routes do not use it; they use `transaction()`."""
        conn = self._free.get(timeout=10)
        try:
            if conn is None or conn.closed:
                conn = psycopg.connect(
                    self._dsn,
                    row_factory=dict_row,
                    connect_timeout=5,
                    options="-c statement_timeout=5000 -c lock_timeout=5000"
                    " -c idle_in_transaction_session_timeout=10000",
                )
            yield conn
        finally:
            if conn is not None and not conn.closed:
                _clean(conn)
            self._free.put(conn)

    @contextmanager
    def transaction(self, tenant: str, user: str = "") -> Iterator[Tx]:
        """A transaction in which only the rows of `tenant` exist. Commits at the end."""
        with self.connection() as conn:
            tx = Tx(conn, tenant or NO_TENANT, user, self._clock)
            yield tx
            conn.commit()

    def close(self) -> None:
        for _ in range(self._free.qsize()):
            conn = self._free.get()
            if conn is not None:
                conn.close()


def _clean(conn: Connection[DictRow]) -> None:
    try:
        conn.rollback()
    except psycopg.Error:
        conn.close()
