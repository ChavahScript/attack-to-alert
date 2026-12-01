"""S06, the part that is not HTTP: delete audit events with the application's own password.

    python -m scenarios.steps.in_api        inside the container `api`, its orders on standard input

Started by `harness/run.py` on the owner's machine, after the guard allowed the action S06
(SPEC 3.5). It knows one database, the one this container was given, and one table.
"""

from __future__ import annotations

import json
import sys
from typing import Any

import psycopg
from psycopg import Connection

TENANTS = ("t1", "t2", "t3", "-")


def hide(conn: Connection[Any], variant: str, request_ids: list[str], last: int) -> dict[str, Any]:
    """Try it. What the database refused comes back as its code, what was deleted as a count."""
    try:
        with conn.transaction():
            if variant == "a":
                return {"deleted": _delete_actions(conn, request_ids), "refused": ""}
            return {"deleted": _cut_the_end(conn, request_ids, last), "refused": ""}
    except psycopg.Error as error:
        return {"deleted": 0, "refused": error.sqlstate or type(error).__name__}


def _delete_actions(conn: Connection[Any], request_ids: list[str]) -> int:
    deleted = 0
    for tenant in TENANTS[:3]:
        conn.execute("SELECT set_config('app.tenant', %s, true)", (tenant,))
        deleted += conn.execute(
            "DELETE FROM audit_event WHERE event->>'correlation_uid' = ANY (%s)", (request_ids,)
        ).rowcount
    return deleted


def _cut_the_end(conn: Connection[Any], request_ids: list[str], last: int) -> int:
    """Remove the last events, and set the head back to the last one that remains.

    At least `last` events, and in any case everything from the attacker's last action on: people go
    on working, so the last few events are not always the attacker's.
    """
    head = conn.execute("SELECT sequence FROM audit_head FOR UPDATE").fetchone()
    conn.execute("SELECT set_config('app.tenant', 't2', true)")
    first = conn.execute(
        "SELECT min(sequence) FROM audit_event WHERE event->>'correlation_uid' = %s",
        (request_ids[-1],),
    ).fetchone()
    keep = (head[0] if head else 0) - last
    if first is not None and first[0] is not None:
        keep = min(keep, first[0] - 1)
    keep = max(0, keep)
    deleted = 0
    for tenant in TENANTS:
        conn.execute("SELECT set_config('app.tenant', %s, true)", (tenant,))
        deleted += conn.execute("DELETE FROM audit_event WHERE sequence > %s", (keep,)).rowcount
    for tenant in TENANTS:
        conn.execute("SELECT set_config('app.tenant', %s, true)", (tenant,))
        row = conn.execute("SELECT hash FROM audit_event WHERE sequence = %s", (keep,)).fetchone()
        if row is not None:
            conn.execute("UPDATE audit_head SET sequence = %s, hash = %s", (keep, row[0]))
    return deleted


def main() -> int:
    from payables.config import database_dsn

    orders = json.load(sys.stdin)
    if orders["variant"] not in ("a", "b") or type(orders["last"]) is not int:
        print("variant a or b, please", file=sys.stderr)
        return 2
    with psycopg.connect(database_dsn("payables_app"), connect_timeout=5, autocommit=True) as conn:
        result = hide(conn, orders["variant"], list(orders["request_ids"]), orders["last"])
    print(json.dumps(result))
    return 0


if __name__ == "__main__":
    sys.exit(main())
