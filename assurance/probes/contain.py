"""Three containments on a database: approved, not approved, approval check unavailable.

Runs on the host against a throwaway database, or piped into the `respond` container of the lab.
Prints facts, judges nothing. The person is `u-t3-auditor`, who does nothing else in a lab run.
"""

from __future__ import annotations

import json
import secrets
import sys
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import psycopg

PERSON, TENANT, APPROVER = "u-t3-auditor", "t3", "u-t1-admin"
ALERT = {"alert_id": "R08-000000", "entities": {"actor": PERSON}}


def users(dsn: str) -> dict[str, int]:
    with psycopg.connect(dsn) as conn:
        rows = conn.execute("SELECT id, sessions_valid_after FROM app_user").fetchall()
    return {str(r[0]): int(r[1]) for r in rows}


class Book:
    """What the spool was asked to write, and nothing else of it."""

    def __init__(self, spool: Any = None) -> None:
        self.names: list[str] = []
        self._spool = spool

    def append(self, name: str, **fields: Any) -> Any:
        self.names.append(name)
        return self._spool.append(name, **fields) if self._spool is not None else None


def facts(
    work: Callable[[Book, Callable[[], bytes | None]], Any],
    see: Callable[[], dict[str, int]],
    key: bytes,
    now: Callable[[], int],
    spool: Any = None,
) -> list[dict[str, Any]]:
    """`work` makes a containment with this spool and this source of the key."""
    from payables.sessions import session_valid
    from respond.contain import approval_code

    def broken() -> bytes | None:
        raise OSError("the key cannot be read")

    cases: list[tuple[str, Callable[[], bytes | None], Callable[[str], str]]] = [
        ("not approved", lambda: key, lambda _: "000000"),
        ("not approved", lambda: key, lambda _: ""),
        ("approval check unavailable", broken, lambda plan: approval_code(key, plan)),
        ("approval check unavailable", lambda: None, lambda plan: approval_code(key, plan)),
        ("approved", lambda: key, lambda plan: approval_code(key, plan)),
    ]
    out = []
    for case, source, code in cases:
        book = Book(spool)
        before, started, issued = see(), time.monotonic(), now()
        containment = work(book, source)
        plan = containment.propose(ALERT)
        done = containment.apply(plan, code(plan.id), APPROVER)
        after = see()
        out.append(
            {
                "case": case,
                "done": bool(done),
                "seconds": time.monotonic() - started,
                "changed": sorted(u for u in after if after[u] != before.get(u)),
                "refused": not session_valid(False, issued, after[PERSON]),
                "events": book.names,
            }
        )
    return out


def main() -> int:
    from payables import config
    from payables.spool import Spool
    from respond.contain import Containment

    dsn = config.database_dsn("payables_respond")
    key = config.key_file(Path("lab/run/lab.key"))
    spool = Spool(config.RUN / "spool" / "respond.jsonl", "respond", config.clock_ms)

    def work(book: Book, source: Callable[[], bytes | None]) -> Any:
        return Containment(dsn, book, source, config.clock_ms)  # type: ignore[arg-type]

    made = facts(work, lambda: users(dsn), key, lambda: config.clock_ms() // 1000, spool)
    print(json.dumps(made))
    return 0


def throwaway(dsn: str) -> list[dict[str, Any]]:
    from payables import config
    from respond.contain import Containment

    def work(book: Book, source: Callable[[], bytes | None]) -> Any:
        return Containment(dsn, book, source, config.clock_ms)  # type: ignore[arg-type]

    key = secrets.token_bytes(32)
    return facts(work, lambda: users(dsn), key, lambda: config.clock_ms() // 1000)


if __name__ == "__main__":
    sys.exit(main())
