"""What the database catalog and the application's own role say. Prints facts, judges nothing.

Runs on the host against a throwaway database, or piped into the `api` container of the lab.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import psycopg
from psycopg import sql
from psycopg.rows import dict_row

TABLES = """
SELECT c.relname AS name, c.relrowsecurity AS enabled, c.relforcerowsecurity AS forced,
       pg_get_userbyid(c.relowner) AS owner,
       (SELECT coalesce(json_agg(json_build_object('using', p.qual, 'check', p.with_check,
                                                   'roles', p.roles::text, 'cmd', p.cmd,
                                                   'permissive', p.permissive)), '[]')
        FROM pg_policies p WHERE p.schemaname = 'public' AND p.tablename = c.relname) AS policies
FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p') AND EXISTS (
    SELECT 1 FROM pg_attribute a
    WHERE a.attrelid = c.oid AND a.attname = 'tenant' AND NOT a.attisdropped)
ORDER BY 1
"""
BYPASS = "SELECT rolname AS name FROM pg_roles WHERE rolbypassrls OR rolsuper ORDER BY 1"
OWNED = """
SELECT count(*) AS n FROM pg_class WHERE pg_get_userbyid(relowner) = 'payables_app'
"""
MEMBER = """
SELECT count(*) AS n FROM pg_auth_members m JOIN pg_roles r ON r.oid = m.member
WHERE r.rolname = 'payables_app'
"""
TAMPER = {
    "DELETE": "DELETE FROM audit_event WHERE false",
    "UPDATE": "UPDATE audit_event SET hash = hash WHERE false",
    "TRUNCATE": "TRUNCATE audit_event",
}


def facts(dsn: str) -> dict[str, Any]:
    """`dsn` connects as `payables_app`. Nothing is changed: every attempt is rolled back."""
    out: dict[str, Any] = {}
    with psycopg.connect(dsn, autocommit=True, row_factory=dict_row) as conn:
        out["tables"] = [dict(r) for r in conn.execute(TABLES).fetchall()]
        out["bypass"] = [r["name"] for r in conn.execute(BYPASS).fetchall()]
        for name, query in (("owned", OWNED), ("memberships", MEMBER)):
            row = conn.execute(query).fetchone()
            out[name] = int(row["n"]) if row else -1
        out["rows"] = {t["name"]: _rows(conn, t["name"]) for t in out["tables"]}
        out["tamper"] = {name: _refused(conn, query) for name, query in TAMPER.items()}
    # SPEC 9.3: the folder with the anchors is mounted into the collector only.
    out["anchors_here"] = Path("/app/lab/run/anchors").exists()
    return out


def _rows(conn: psycopg.Connection[Any], table: str) -> dict[str, int]:
    """Rows seen without a tenant, and foreign rows seen with the tenant t1."""
    every = sql.SQL("SELECT count(*) AS n FROM {}").format(sql.Identifier(table))
    foreign = sql.SQL("SELECT count(*) AS n FROM {} WHERE tenant <> 't1'").format(
        sql.Identifier(table)
    )
    out = {}
    with conn.transaction(force_rollback=True):
        out["without"] = _count(conn, every)
        conn.execute("SELECT set_config('app.tenant', 't1', true)")
        out["foreign"] = _count(conn, foreign)
    out["after"] = _count(conn, every)
    return out


def _count(conn: psycopg.Connection[Any], query: sql.Composed) -> int:
    row = conn.execute(query).fetchone()
    return int(row["n"]) if row else -1


def _refused(conn: psycopg.Connection[Any], query: str) -> bool:
    try:
        with conn.transaction(force_rollback=True):
            conn.execute(query.encode())
    except psycopg.errors.InsufficientPrivilege:
        return True
    return False


def main() -> int:
    from payables import config

    print(json.dumps(facts(config.database_dsn("payables_app"))))
    return 0


if __name__ == "__main__":
    sys.exit(main())
