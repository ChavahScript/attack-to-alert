"""Appending to the audit chain of the source `api` (SPEC 5.2, 9.3).

The head row is locked until the transaction ends. Sequence numbers therefore become visible in
order and without gaps, and an event is committed or lost together with the change it records.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from psycopg import Connection

from payables.events import Event, canonical, chain_hash

LOG_NAME = "api"


def append(conn: Connection[Any], tenant: str, clock: Callable[[], int], event: Event) -> Event:
    """Chain one event inside the caller's transaction, whose tenant setting is `tenant`."""
    head = conn.execute("SELECT sequence, hash FROM audit_head FOR UPDATE").fetchone()
    if head is None:
        raise RuntimeError("audit_head has no row")
    stored = {
        **event,
        "log_name": LOG_NAME,
        "sequence": head["sequence"] + 1,
        "time": max(clock(), event["time"]),
    }
    body = canonical(stored)
    digest = chain_hash(bytes.fromhex(head["hash"]), body).hex()
    conn.execute(
        "INSERT INTO audit_event (tenant, sequence, event, prev_hash, hash)"
        " VALUES (%s, %s, %s::json, %s, %s)",
        (tenant, stored["sequence"], body.decode("utf-8"), head["hash"], digest),
    )
    conn.execute("UPDATE audit_head SET sequence = %s, hash = %s", (stored["sequence"], digest))
    return stored
