"""`make bench-audit`: what the audit write costs (SPEC 5.6).

Appends events to a database of its own, each in a transaction of its own as a refusal does, and
compares it with the same transaction without the event. Prints milliseconds; keeps nothing.
"""

from __future__ import annotations

import secrets
import sys
import time
from collections.abc import Callable

from psycopg.conninfo import make_conninfo

from migrations.apply import create_database, drop_database, open_cluster, role_dsn
from payables.config import clock_ms
from payables.db import Pool
from payables.events import make_event

ROUNDS = 2_000


def measure(pool: Pool, work: Callable[[Pool], None]) -> list[float]:
    times = []
    for _ in range(ROUNDS):
        start = time.perf_counter()
        work(pool)
        times.append((time.perf_counter() - start) * 1000)
    return sorted(times)


def without(pool: Pool) -> None:
    with pool.transaction("t1") as tx:
        tx.one("SELECT 1 AS one")


def with_event(pool: Pool) -> None:
    with pool.transaction("t1") as tx:
        tx.one("SELECT 1 AS one")
        tx.append(make_event("invoice.read", decision="allow", actor_tenant_uid="t1"))


def main() -> int:
    cluster = open_cluster()
    if cluster is None:
        print("no database: make dev-up, or set A2A_ADMIN_DSN", file=sys.stderr)
        return 69
    admin, passwords = cluster
    name = f"a2a_bench_{secrets.token_hex(6)}"
    create_database(admin, name)
    pool = Pool(
        role_dsn(make_conninfo(admin, dbname=name), "payables_app", passwords["payables_app"]),
        clock_ms,
    )
    try:
        for label, work in (("without", without), ("with", with_event)):
            times = measure(pool, work)
            middle, high = times[ROUNDS // 2 - 1], times[ROUNDS * 95 // 100 - 1]
            print(f"{label:8} event: p50 {middle:.2f} ms, p95 {high:.2f} ms, n {ROUNDS}")
    finally:
        pool.close()
        drop_database(admin, name)
    return 0


if __name__ == "__main__":
    sys.exit(main())
