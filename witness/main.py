"""The container `witness`.

    python -m witness.main before --run R        with {"marker": ...} on standard input
    python -m witness.main truth --run R         with identity and record on standard input
    python -m witness.main truth --run R --draft the same to standard output, and no file

Writes `lab/run/truth/`, which is mounted into no other container and never into the engine.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections.abc import Sequence
from dataclasses import asdict
from pathlib import Path
from typing import Any

import psycopg
from psycopg import Connection
from psycopg.rows import dict_row

from payables import config
from witness.oracle import State, truth

TRUTH = config.RUN / "truth"
CANARIES = config.RUN / "canaries.txt"
RUN_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,79}")
MARKER = re.compile(r"RUNMARK-[0-9a-f]{16}")


def read_state(conn: Connection[Any], marker: str, request_ids: Sequence[str]) -> State:
    """One consistent look at the database. Reads only; the role can do nothing else."""
    if not MARKER.fullmatch(marker):
        raise ValueError("not a marker")
    with conn.transaction():
        conn.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        roles = conn.execute("SELECT id, roles FROM app_user").fetchall()
        invoices = conn.execute(
            "SELECT tenant, id, state, touched_by, approved_by FROM invoice"
            " WHERE strpos(memo, %s) > 0 ORDER BY tenant, id",
            (marker,),
        ).fetchall()
        changes = conn.execute(
            "SELECT tenant, id, vendor_id, state, touched_by FROM bank_change"
            " WHERE account_token = %s ORDER BY tenant, id",
            (marker,),
        ).fetchall()
        events = conn.execute(
            "SELECT event FROM audit_event WHERE event->>'correlation_uid' = ANY (%s)"
            " ORDER BY sequence",
            (list(request_ids),),
        ).fetchall()
    return State(
        {r["id"]: sorted(r["roles"]) for r in roles},
        invoices,
        changes,
        [e["event"] for e in events],
    )


def connect() -> Connection[Any]:
    return psycopg.connect(
        config.database_dsn("harness_ro"), autocommit=True, row_factory=dict_row, connect_timeout=5
    )


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m witness.main")
    parser.add_argument("command", choices=("before", "truth"))
    parser.add_argument("--run", required=True)
    parser.add_argument("--draft", action="store_true")
    parser.add_argument("--folder", type=Path, default=TRUTH)
    args = parser.parse_args(argv)
    if not RUN_NAME.fullmatch(args.run):
        print("not a run name", file=sys.stderr)
        return 2
    orders = json.load(sys.stdin)
    first = args.folder / f"{args.run}.before.json"
    with connect() as conn:
        if args.command == "before":
            state = read_state(conn, orders["marker"], ())
            first.write_text(json.dumps(asdict(state)), encoding="utf-8")
            return 0
        record = orders["record"]
        ids = [r["request_id"] for r in record["requests"]]
        after = read_state(conn, record["marker"], ids)
    before = State(**json.loads(first.read_text(encoding="utf-8")))
    canaries = frozenset(CANARIES.read_text(encoding="ascii").split())
    text = json.dumps(truth(orders["identity"], record, before, after, canaries), indent=1)
    if not args.draft:
        (args.folder / f"{args.run}.json").write_text(text + "\n", encoding="utf-8")
    print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
