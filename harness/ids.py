"""Object ids that the harness gives to the steps, read as `harness_ro` (SCENARIOS, S01)."""

from __future__ import annotations

from random import Random
from typing import Any

import psycopg
from psycopg import Connection

from payables import config


def choose(conn: Connection[Any], seed: int) -> dict[str, list[str]]:
    """Seeded invoices and vendors, in an order drawn by the seed."""
    random = Random(f"ids|{seed}")  # noqa: S311 - repeatable on purpose
    found: dict[str, list[str]] = {}
    for tenant in ("t1", "t2", "t3"):
        rows = conn.execute(
            "SELECT id FROM invoice WHERE tenant = %s AND state = 'approved' ORDER BY id", (tenant,)
        ).fetchall()
        found[tenant] = [r[0] for r in rows]
        random.shuffle(found[tenant])
    rows = conn.execute(
        "SELECT id FROM invoice WHERE tenant = 't1' AND state = 'submitted'"
        " AND touched_by = ARRAY['u-t1-dual'] ORDER BY id"
    ).fetchall()
    found["submitted_by_dual"] = [r[0] for r in rows]
    random.shuffle(found["submitted_by_dual"])
    rows = conn.execute("SELECT id FROM vendor WHERE tenant = 't1' ORDER BY id").fetchall()
    found["vendor_t1"] = [r[0] for r in rows]
    random.shuffle(found["vendor_t1"])
    return found


def read_ids(seed: int) -> dict[str, list[str]]:
    with psycopg.connect(
        config.database_dsn("harness_ro"), autocommit=True, connect_timeout=5
    ) as conn:
        return choose(conn, seed)
