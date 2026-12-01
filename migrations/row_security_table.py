"""Reproduces the table of SPEC 5.4 on a fresh database and prints one line per situation.

    make dev-up && uv run python -m migrations.row_security_table

Exit code 0 when every line is as the specification says. The database is made and dropped here.
The last line gives BYPASSRLS to a scratch role made for it, never to a role of the application.
"""

from __future__ import annotations

import secrets
import sys
from collections.abc import Callable

import psycopg
from psycopg import Connection, sql
from psycopg.conninfo import make_conninfo

from migrations.apply import (
    create_database,
    drop_database,
    open_cluster,
    role_dsn,
)

TENANT_TABLES = (
    "app_user",
    "vendor",
    "invoice",
    "attachment",
    "bank_change",
    "link_issue",
    "session_seen",
    "audit_event",
)
_ROWS = """
INSERT INTO app_user (tenant, id, idp_sub, roles) VALUES
    ('t1', 'u1', 's1', '{clerk}'), ('t2', 'u2', 's2', '{clerk}');
INSERT INTO vendor (tenant, id, name, account_token) VALUES
    ('t1', 'v1', 'a', 'x'), ('t2', 'v2', 'b', 'y');
INSERT INTO invoice (tenant, id, vendor_id, amount_cents, memo, state, touched_by) VALUES
    ('t1', 'i1', 'v1', 1, 'm', 'draft', '{u1}'), ('t2', 'i2', 'v2', 1, 'm', 'draft', '{u2}');
INSERT INTO attachment VALUES ('t1', 'f1', 'i1', 'a', 'h'), ('t2', 'f2', 'i2', 'b', 'h');
INSERT INTO bank_change (tenant, id, vendor_id, account_token, state, touched_by) VALUES
    ('t1', 'b1', 'v1', 'x', 'proposed', '{u1}'), ('t2', 'b2', 'v2', 'y', 'proposed', '{u2}');
INSERT INTO link_issue VALUES ('t1', 'l1', 'u1', 'f1', 1), ('t2', 'l2', 'u2', 'f2', 1);
INSERT INTO session_seen VALUES ('t1', 'u1', 's', 1, 1), ('t2', 'u2', 's', 1, 1);
INSERT INTO audit_event VALUES ('t1', 1, '{}', 'p', 'h'), ('t2', 2, '{}', 'p', 'h');
"""
_INSERT = (
    "INSERT INTO invoice (tenant, id, vendor_id, amount_cents, memo, state, touched_by) "
    "VALUES (%s, %s, %s, 1, 'm', 'draft', '{u}')"
)


def _tenant_tables(conn: Connection) -> set[str]:
    rows = conn.execute(
        """
        SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
        JOIN pg_attribute a ON a.attrelid = c.oid AND a.attname = 'tenant' AND NOT a.attisdropped
        WHERE n.nspname = 'public' AND c.relkind = 'r'
          AND c.relrowsecurity AND c.relforcerowsecurity
          AND (SELECT count(*) FROM pg_policy p WHERE p.polrelid = c.oid) = 1
        """
    )
    return {row[0] for row in rows}


def _counts(conn: Connection) -> dict[str, int]:
    out = {}
    for table in TENANT_TABLES:
        row = conn.execute(sql.SQL("SELECT count(*) FROM {}").format(sql.Identifier(table)))
        out[table] = (row.fetchone() or (-1,))[0]
    return out


def _set(conn: Connection, tenant: str, local: bool = True) -> None:
    conn.execute("SELECT set_config('app.tenant', %s, %s)", (tenant, local))


def _error(conn: Connection, *values: str) -> str:
    """The SQL state and the message without the values that were sent, or 'accepted'."""
    try:
        with conn.transaction(force_rollback=True):
            conn.execute(_INSERT, values)
    except psycopg.Error as error:
        return f"{error.sqlstate} {error.diag.message_primary}"
    return "accepted"


def _no_tenant(conn: Connection) -> bool:
    return set(_counts(conn).values()) == {0} and _error(conn, "t1", "n", "v1").startswith("42501")


def _local(conn: Connection) -> bool:
    _set(conn, "t1")
    return set(_counts(conn).values()) == {1}


def _after_commit(conn: Connection) -> bool:
    _set(conn, "t1")
    conn.commit()
    setting = conn.execute("SELECT current_setting('app.tenant', true)").fetchone()
    empty = _error(conn, "", "n", "v1")
    print(f"    setting after commit: {setting!r}; insert with the empty tenant: {empty}")
    return setting == ("",) and set(_counts(conn).values()) == {0} and empty.startswith("23514")


def _session(conn: Connection) -> bool:
    _set(conn, "t1", local=False)
    conn.commit()
    carried = set(_counts(conn).values()) == {1}
    _set(conn, "", local=False)
    conn.commit()
    return carried


def _other_tenant(conn: Connection) -> bool:
    _set(conn, "t1")
    return _error(conn, "t2", "n", "v2").startswith("42501")


def _key_probe(conn: Connection) -> bool:
    _set(conn, "t1")
    return _error(conn, "t1", "i2", "v1") == _error(conn, "t1", "fresh", "v1") == "accepted"


def _vendor_probe(conn: Connection) -> bool:
    _set(conn, "t1")
    foreign, missing = _error(conn, "t1", "n", "v2"), _error(conn, "t1", "n", "none")
    return foreign == missing and foreign.startswith("23503")


def _owner(conn: Connection) -> bool:
    conn.execute("SET LOCAL ROLE payables_owner")
    none = set(_counts(conn).values()) == {0}
    _set(conn, "t1")
    return none and set(_counts(conn).values()) == {1}


def _superuser(conn: Connection) -> bool:
    return set(_counts(conn).values()) == {2}


def _bypass_in_open_transaction(admin: Connection, conn: Connection) -> bool:
    before = set(_counts(conn).values())
    admin.execute("ALTER ROLE a2a_scratch_bypass BYPASSRLS")
    admin.commit()
    return before == {0} and set(_counts(conn).values()) == {2}


def run(admin_dsn: str, passwords: dict[str, str]) -> bool:
    name = f"a2a_rls_{secrets.token_hex(6)}"
    dsn = create_database(admin_dsn, name)
    results: list[bool] = []
    try:
        with psycopg.connect(dsn) as admin:
            print(admin.execute("SELECT version()").fetchone())
            seen = _tenant_tables(admin)
            print(f"{len(seen)} tables with a tenant column, forced row security and one policy")
            results.append(seen == set(TENANT_TABLES))
            admin.execute(_ROWS)
            admin.commit()
            app = role_dsn(dsn, "payables_app", passwords["payables_app"])
            lines: tuple[tuple[str, str, Callable[[Connection], bool]], ...] = (
                (app, "no tenant set: 0 rows of 8 tables, insert refused", _no_tenant),
                (app, "tenant set locally: only its rows", _local),
                (app, "after commit: 0 rows, setting '', empty tenant refused", _after_commit),
                (app, "tenant set for the session carries over (W03)", _session),
                (app, "insert with another tenant: refused by WITH CHECK", _other_tenant),
                (app, "key probe with another tenant's id: same as a fresh id", _key_probe),
                (app, "another tenant's vendor and a missing one: one error", _vendor_probe),
                (dsn, "table owner is subject to the policy (FORCE)", _owner),
                (dsn, "superuser bypasses", _superuser),
            )
            for where, text, check in lines:
                with psycopg.connect(where) as conn:
                    results.append(check(conn))
                    conn.rollback()
                print(f"{'as specified' if results[-1] else 'DIFFERENT'}: {text}")
            results.append(_bypass(admin, dsn))
    finally:
        drop_database(admin_dsn, name)
    return all(results)


def _bypass(admin: Connection, dsn: str) -> bool:
    """BYPASSRLS given by hand, seen from a transaction that was already open."""
    secret = secrets.token_hex(16)
    admin.execute(
        sql.SQL("CREATE ROLE a2a_scratch_bypass LOGIN PASSWORD {}").format(sql.Literal(secret))
    )
    admin.execute("GRANT USAGE ON SCHEMA public TO a2a_scratch_bypass")
    admin.execute("GRANT SELECT ON ALL TABLES IN SCHEMA public TO a2a_scratch_bypass")
    admin.execute(
        sql.SQL("GRANT CONNECT ON DATABASE {} TO a2a_scratch_bypass").format(
            sql.Identifier(admin.info.dbname)
        )
    )
    admin.commit()
    try:
        scratch = make_conninfo(dsn, user="a2a_scratch_bypass", password=secret)
        with psycopg.connect(scratch) as conn:
            good = _bypass_in_open_transaction(admin, conn)
    finally:
        admin.rollback()
        admin.execute("DROP OWNED BY a2a_scratch_bypass")
        admin.execute("DROP ROLE a2a_scratch_bypass")
        admin.commit()
    text = "BYPASSRLS takes effect inside an open transaction (DR1)"
    print(f"{'as specified' if good else 'DIFFERENT'}: {text}")
    return good


def main() -> int:
    cluster = open_cluster()
    if cluster is None:
        print("no database: make dev-up, or set A2A_ADMIN_DSN", file=sys.stderr)
        return 69
    return 0 if run(*cluster) else 1


if __name__ == "__main__":
    sys.exit(main())
