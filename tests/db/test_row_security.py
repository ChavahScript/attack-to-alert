"""T1.03 to T1.05 and T1.07: row security from the application's connection (SPEC 5.4)."""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

import psycopg
import pytest

from tests.db.test_catalog import INSERTS, TENANT_TABLES
from tests.support import TestDatabase, needs

needs("migrations/002_schema.sql")

pytestmark = pytest.mark.db


@pytest.fixture
def app(database: TestDatabase) -> Iterator[Any]:
    """`payables_app`, with at least one row of t1 and t2 in each of the eight tables."""
    with database.admin() as conn:
        for tenant in ("t1", "t2"):
            key = {"t": tenant, "u": f"u-{tenant}-clerk"}
            conn.execute(
                "INSERT INTO bank_change (tenant, id, vendor_id, account_token, state, touched_by)"
                " SELECT tenant, 'bc-' || tenant, id, 'a', 'proposed', '{}' FROM vendor"
                " WHERE tenant = %(t)s LIMIT 1",
                key,
            )
            conn.execute(
                "INSERT INTO link_issue SELECT tenant, 'li-' || tenant, %(u)s, id, 1"
                " FROM attachment WHERE tenant = %(t)s LIMIT 1",
                key,
            )
            conn.execute("INSERT INTO session_seen VALUES (%(t)s, %(u)s, 's', 1, 1)", key)
            conn.execute(
                "INSERT INTO audit_event"
                " SELECT %(t)s, 1000 + ascii(right(%(t)s, 1)), '{}', 'p', 'h'",
                key,
            )
    with database.role("payables_app") as conn:
        yield conn


def tenant(conn: Any, name: str, local: bool = True) -> None:
    conn.execute("SELECT set_config('app.tenant', %s, %s)", (name, local))


def seen(conn: Any) -> dict[str, set[str]]:
    return {
        table: {r["tenant"] for r in conn.execute(f"SELECT tenant FROM {table}").fetchall()}
        for table in sorted(TENANT_TABLES)
    }


def insert(conn: Any, table: str, name: str, key: str = "fresh", other: str | None = None) -> None:
    """One row of tenant `name`. `other`: the tenant whose vendor, user or file is referred to."""
    ref = other or name
    values = {"t": name, "k": key, "u": f"u-{ref}-clerk", "r": REFERRED[ref]}
    conn.execute(ROWS[table], values)


ROWS = {
    "invoice": "INSERT INTO invoice (tenant, id, vendor_id, amount_cents, memo, state, touched_by)"
    " VALUES (%(t)s, %(k)s, %(r)s, 1, 'm', 'draft', '{}')",
    "bank_change": "INSERT INTO bank_change (tenant, id, vendor_id, account_token, state,"
    " touched_by) VALUES (%(t)s, %(k)s, %(r)s, 'a', 'proposed', '{}')",
    "link_issue": "INSERT INTO link_issue SELECT %(t)s, %(k)s, %(u)s, 'no-file', 1",
    "session_seen": "INSERT INTO session_seen VALUES (%(t)s, %(u)s, %(k)s, 1, 1)",
    "audit_event": "INSERT INTO audit_event VALUES (%(t)s, 77777, '{}', 'p', 'h')",
    "app_user": "INSERT INTO app_user (tenant, id, idp_sub, roles)"
    " VALUES (%(t)s, %(k)s, %(k)s, '{}')",
    "vendor": "INSERT INTO vendor (tenant, id, name, account_token)"
    " VALUES (%(t)s, %(k)s, 'n', 'a')",
    "attachment": "INSERT INTO attachment VALUES (%(t)s, %(k)s, %(r)s, 'x', 'h')",
}
REFERRED = {"t1": "none", "t2": "none", "": "none"}


@pytest.fixture(autouse=True)
def _vendors(database: TestDatabase) -> None:
    for name in ("t1", "t2"):
        rows = database.rows("SELECT id FROM vendor WHERE tenant = %s ORDER BY id", (name,))
        REFERRED[name] = rows[0]["id"]


def test_t1_03_no_tenant_no_rows(app: Any) -> None:
    assert all(found == set() for found in seen(app).values())


@pytest.mark.parametrize("table", sorted(TENANT_TABLES))
@pytest.mark.parametrize("name", ["t1", "t2", ""])
def test_t1_03_no_tenant_no_insert(app: Any, table: str, name: str) -> None:
    with pytest.raises((psycopg.errors.InsufficientPrivilege, psycopg.errors.CheckViolation)):
        insert(app, table, name)


def test_t1_04_tenant_set_locally(app: Any) -> None:
    for name in ("t1", "t2"):
        tenant(app, name)
        assert all(found == {name} for found in seen(app).values()), seen(app)


def test_t1_04_after_a_commit(app: Any) -> None:
    tenant(app, "t1")
    assert seen(app)["invoice"] == {"t1"}
    app.commit()
    assert app.execute("SELECT current_setting('app.tenant', true) AS s").fetchone() == {"s": ""}
    assert all(found == set() for found in seen(app).values())


@pytest.mark.parametrize("table", sorted(TENANT_TABLES))
def test_t1_04_empty_text_state(app: Any, table: str) -> None:
    tenant(app, "t1")
    app.commit()
    for name in ("", "t1"):
        with pytest.raises(psycopg.errors.Error) as refused:
            insert(app, table, name)
        assert refused.value.sqlstate in ("42501", "23514")
        app.rollback()
    assert app.execute(f"SELECT count(*) AS n FROM {table}").fetchone() == {"n": 0}


@pytest.mark.parametrize("name", ["", "t1 ", "T1", "t", "%", "t1,t2", "t1' OR '1'='1"])
def test_t1_04_other_values(app: Any, name: str) -> None:
    tenant(app, name)
    assert all(found == set() for found in seen(app).values())


def test_t1_04_a_rollback_to_a_savepoint_takes_the_tenant_back(app: Any) -> None:
    tenant(app, "t1")
    with app.transaction(force_rollback=True):
        tenant(app, "t2")
        assert seen(app)["vendor"] == {"t2"}
    assert seen(app)["vendor"] == {"t1"}


def error(conn: Any, table: str, **values: Any) -> tuple[str, str]:
    try:
        with conn.transaction(force_rollback=True):
            insert(conn, table, **values)
    except psycopg.Error as refused:
        return str(refused.sqlstate), str(refused.diag.message_primary)
    return "00000", "accepted"


@pytest.mark.parametrize("table", sorted(INSERTS))
def test_t1_05_insert_with_another_tenant(app: Any, table: str) -> None:
    tenant(app, "t1")
    assert error(app, table, name="t2")[0] == "42501"


@pytest.mark.parametrize(
    ("table", "foreign"),
    [
        ("invoice", "SELECT id AS k FROM invoice WHERE tenant = 't2' LIMIT 1"),
        ("bank_change", "SELECT id AS k FROM bank_change WHERE tenant = 't2' LIMIT 1"),
        ("session_seen", "SELECT session_uid AS k FROM session_seen WHERE tenant = 't2'"),
    ],
)
def test_t1_05_another_tenants_id_as_key(
    app: Any, database: TestDatabase, table: str, foreign: str
) -> None:
    key = database.rows(foreign)[0]["k"]
    tenant(app, "t1")
    if table == "session_seen":
        key = "only-t2"
        with database.admin() as conn:
            conn.execute("UPDATE session_seen SET session_uid = %s WHERE tenant = 't2'", (key,))
    assert error(app, table, name="t1", key=key) == error(app, table, name="t1", key="fresh-key")
    assert error(app, table, name="t1", key=key)[1] == "accepted"


def test_t1_05_another_tenants_sequence_as_key(app: Any, database: TestDatabase) -> None:
    with database.admin() as conn:
        conn.execute("INSERT INTO audit_event VALUES ('t2', 77777, '{}', 'p', 'h')")
    tenant(app, "t1")
    assert error(app, "audit_event", name="t1") == ("00000", "accepted")


@pytest.mark.parametrize("table", ["invoice", "bank_change"])
def test_t1_05_another_tenants_vendor_and_a_missing_one(app: Any, table: str) -> None:
    tenant(app, "t1")
    foreign = error(app, table, name="t1", other="t2")
    REFERRED["t2"] = "no-such-vendor"
    missing = error(app, table, name="t1", other="t2")
    assert foreign == missing
    assert foreign[0] == "23503"


def test_t1_05_another_tenants_user_and_a_missing_one(app: Any) -> None:
    tenant(app, "t1")
    statement = "INSERT INTO session_seen VALUES ('t1', %s, 'k', 1, 1)"
    found = []
    for user in ("u-t2-clerk", "u-nobody"):
        with pytest.raises(psycopg.Error) as refused, app.transaction(force_rollback=True):
            app.execute(statement, (user,))
        found.append((refused.value.sqlstate, refused.value.diag.message_primary))
    assert found[0] == found[1]


def test_t1_05_an_update_cannot_move_a_row(app: Any) -> None:
    tenant(app, "t1")
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        app.execute("UPDATE invoice SET tenant = 't2'")


def test_t1_05_an_update_reaches_own_rows_only(app: Any, database: TestDatabase) -> None:
    before = database.rows("SELECT * FROM vendor WHERE tenant <> 't1' ORDER BY tenant, id")
    tenant(app, "t1")
    done = app.execute("UPDATE vendor SET account_token = 'changed'")
    app.commit()
    assert done.rowcount == 10
    assert database.rows("SELECT * FROM vendor WHERE tenant <> 't1' ORDER BY tenant, id") == before


@pytest.mark.parametrize(
    "statement",
    [
        "UPDATE audit_event SET event = '{}'",
        "UPDATE audit_event SET hash = 'x'",
        "UPDATE audit_event SET tenant = tenant",
        "DELETE FROM audit_event",
        "TRUNCATE audit_event",
        "DROP TABLE audit_event",
        "ALTER TABLE audit_event DISABLE ROW LEVEL SECURITY",
        "CREATE POLICY mine ON audit_event USING (true)",
        "DELETE FROM audit_head",
        "INSERT INTO audit_head (only_row, sequence, hash) VALUES (true, 1, 'x')",
    ],
)
def test_t1_07_the_audit_table_is_insert_only(app: Any, statement: str) -> None:
    tenant(app, "t1")
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        app.execute(statement)


@pytest.mark.parametrize("table", sorted(TENANT_TABLES))
def test_t1_07_nothing_can_be_deleted(app: Any, table: str) -> None:
    tenant(app, "t1")
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        app.execute(f"DELETE FROM {table}")


@pytest.mark.parametrize("role", ["payables_respond", "collector_ro", "harness_ro"])
def test_t1_07_nor_by_the_other_roles(database: TestDatabase, role: str) -> None:
    for statement in (
        "UPDATE audit_event SET hash = 'x'",
        "DELETE FROM audit_event",
        "TRUNCATE audit_event",
        "INSERT INTO audit_event VALUES ('t1', 1, '{}', 'p', 'h')",
    ):
        with database.role(role) as conn, pytest.raises(psycopg.errors.InsufficientPrivilege):
            conn.execute(statement)


def test_the_bypassing_roles_read_every_tenant(database: TestDatabase) -> None:
    for role, table in (
        ("harness_ro", "invoice"),
        ("payables_respond", "app_user"),
    ):
        with database.role(role) as conn:
            rows = conn.execute(f"SELECT DISTINCT tenant FROM {table}").fetchall()
            assert {r["tenant"] for r in rows} == {"t1", "t2", "t3"}, role


def test_respond_may_write_one_column(database: TestDatabase) -> None:
    with database.role("payables_respond") as conn:
        conn.execute("UPDATE app_user SET sessions_valid_after = 5 WHERE id = 'u-t1-clerk'")
        conn.rollback()
        for column in ("roles = '{admin}'", "disabled = true", "tenant = 't2'", "id = 'x'"):
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                conn.execute(f"UPDATE app_user SET {column}")
            conn.rollback()
