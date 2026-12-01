"""The stored chain of the source `api` and the collector's own anchors, as JSON.

Piped into the `collector` container of the lab, the only one that holds both.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import psycopg


def facts(dsn: str, anchors: Path) -> dict[str, Any]:
    """Anchors first: an anchor is never ahead of the rows that are read after it."""
    points = [json.loads(line) for line in anchors.read_text(encoding="utf-8").splitlines()]
    with psycopg.connect(dsn) as conn:
        rows = conn.execute(
            "SELECT sequence, event::text, prev_hash, hash FROM audit_event ORDER BY sequence"
        ).fetchall()
    return {"rows": [list(r) for r in rows], "anchors": points}


def main() -> int:
    from payables import config

    run = Path("lab/run")
    print(json.dumps(facts(config.database_dsn("collector_ro"), run / "anchors" / "api.jsonl")))
    return 0


if __name__ == "__main__":
    sys.exit(main())
