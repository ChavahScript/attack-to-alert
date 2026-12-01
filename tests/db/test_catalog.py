"""T1.01, T1.02, T1.06: tables, roles and functions of a fresh database (SPEC 5.2 to 5.4)."""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

import psycopg
import pytest

from tests.support import TestDatabase, needs

needs("migrations/002_schema.sql")

pytestmark = pytest.mark.db

TENANT_TABLES = {
    "app_user",
    "vendor",
    "invoice",
    "attachment",
    "bank_change",
    "link_issue",
    "session_seen",
    "audit_event",
}
BYPASS = {"payables_lookup", "payables_respond", "collector_ro", "harness_ro"}
BOOTSTRAP = "postgres"
ROLES = {"payables_owner", "payables_app", *BYPASS}
INSERTS = {"invoice", "bank_change", "link_issue", "session_seen", "audit_event"}
UPDATES = {"invoice", "bank_change", "vendor", "app_user", "session_seen"}


@pytest.fixture
def admin(database: TestDatabase) -> Iterator[Any]:
    with database.admin() as conn:
        yield conn


def unsafe_tables(conn: Any) -> tuple[set[str], list[str]]:
    """Tables with a tenant column, and what is wrong with each of them."""
    rows = conn.execute(
        """
        SELECT c.relname AS name, c.relrowsecurity AS on, c.relforcerowsecurity AS forced,
               (SELECT count(*) FROM pg_policy p WHERE p.polrelid = c.oid) AS policies,
               (SELECT string_agg(pg_get_expr(p.polqual, p.polrelid) || '|' ||
                                  pg_get_expr(p.polwithcheck, p.polrelid), ';')
                FROM pg_policy p WHERE p.polrelid = c.oid) AS text,
               (SELECT bool_and(p.polcmd = '*' AND p.polpermissive)
                FROM pg_policy p WHERE p.polrelid = c.oid) AS every,
               (SELECT count(*) FROM pg_constraint k WHERE k.conrelid = c.oid
                AND k.contype = 'c' AND pg_get_constraintdef(k.oid) LIKE '%(tenant <> ''''%')
                   AS filled,
               (SELECT a.attname FROM pg_constraint k JOIN pg_attribute a
                ON a.attrelid = c.oid AND a.attnum = k.conkey[1]
                WHERE k.conrelid = c.oid AND k.contype = 'p') AS first_key
        FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
        JOIN pg_attribute t ON t.attrelid = c.oid AND t.attname = 'tenant' AND NOT t.attisdropped
        WHERE n.nspname NOT IN ('pg_catalog', 'information_schema') AND c.relkind IN ('r', 'p')
        """
    ).fetchall()
    faults = []
    rule = "(tenant = current_setting('app.tenant'::text, true))"
    for row in rows:
        for what, good in (
            ("row security is off", row["on"]),
            ("row security is not forced", row["forced"]),
            ("not one policy", row["policies"] == 1),
            ("another policy", row["text"] == f"{rule}|{rule}"),
            ("a policy for some commands", row["every"]),
            ("an empty tenant is possible", row["filled"] >= 1),
            ("the key does not begin with the tenant", row["first_key"] == "tenant"),
        ):
            if not good:
                faults.append(f"{row['name']}: {what}")
    return {row["name"] for row in rows}, faults


def test_t1_01_all_eight_tables(admin: Any) -> None:
    names, faults = unsafe_tables(admin)
    assert names == TENANT_TABLES
    assert faults == []


def test_t1_01_a_ninth_table_fails_the_check(admin: Any) -> None:
    admin.execute("CREATE TABLE ninth (tenant text, id text)")
    names, faults = unsafe_tables(admin)
    assert names == {*TENANT_TABLES, "ninth"}
    assert "ninth: row security is off" in faults


@pytest.mark.parametrize(
    "change",
    [
        "ALTER TABLE invoice DISABLE ROW LEVEL SECURITY",
        "ALTER TABLE invoice NO FORCE ROW LEVEL SECURITY",
        "CREATE POLICY more ON invoice USING (true)",
        "ALTER POLICY tenant_only ON invoice USING (true)",
        "ALTER POLICY tenant_only ON invoice WITH CHECK (true)",
        "DROP POLICY tenant_only ON invoice",
    ],
)
def test_t1_01_the_check_can_fail(admin: Any, change: str) -> None:
    admin.execute(change)
    assert unsafe_tables(admin)[1] != []


def test_t1_01_foreign_keys_carry_the_tenant(admin: Any) -> None:
    rows = admin.execute(
        "SELECT conname, pg_get_constraintdef(oid) AS text FROM pg_constraint WHERE contype = 'f'"
    ).fetchall()
    assert len(rows) >= 5
    for row in rows:
        assert row["text"].startswith("FOREIGN KEY (tenant, "), row["conname"]
        assert "(tenant, " in row["text"].partition("REFERENCES")[2], row["conname"]


# T1.02 ------------------------------------------------------------------------------------------


def grants(conn: Any) -> set[tuple[str, str, str, str]]:
    """(role, table, privilege, column or '') of every grant to a role or to PUBLIC."""
    rows = conn.execute(
        """
        SELECT coalesce(g.rolname, 'PUBLIC') AS who, c.relname AS tab, a.privilege_type AS what,
               '' AS col, a.is_grantable AS passes, c.relowner = a.grantee AS own
        FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
        CROSS JOIN aclexplode(coalesce(c.relacl, acldefault('r', c.relowner))) a
        LEFT JOIN pg_roles g ON g.oid = a.grantee
        WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p', 'v', 'm', 'S')
        UNION ALL
        SELECT coalesce(g.rolname, 'PUBLIC'), c.relname, a.privilege_type, t.attname,
               a.is_grantable, c.relowner = a.grantee
        FROM pg_attribute t JOIN pg_class c ON c.oid = t.attrelid
        JOIN pg_namespace n ON n.oid = c.relnamespace CROSS JOIN aclexplode(t.attacl) a
        LEFT JOIN pg_roles g ON g.oid = a.grantee
        WHERE n.nspname = 'public'
        """
    ).fetchall()
    assert not any(r["passes"] for r in rows if not r["own"]), "nobody may pass a right on"
    return {(r["who"], r["tab"], r["what"], r["col"]) for r in rows if not r["own"]}


def of(all_grants: set[tuple[str, str, str, str]], role: str) -> set[tuple[str, str, str]]:
    return {(tab, what, col) for who, tab, what, col in all_grants if who == role}


def test_t1_02_attributes(admin: Any) -> None:
    rows = {r["rolname"]: r for r in admin.execute("SELECT * FROM pg_roles").fetchall()}
    assert rows.keys() >= ROLES
    for name in ROLES:
        row = rows[name]
        assert not row["rolsuper"], name
        assert not row["rolcreaterole"], name
        assert not row["rolcreatedb"], name
        assert not row["rolreplication"], name
        assert row["rolbypassrls"] is (name in BYPASS), name
    assert rows["payables_lookup"]["rolcanlogin"] is False
    bypassing = {name for name, row in rows.items() if row["rolbypassrls"]}
    assert bypassing == {*BYPASS, BOOTSTRAP}
    assert {name for name, row in rows.items() if row["rolsuper"]} == {BOOTSTRAP}


def test_t1_02_the_owner_cannot_log_in(admin: Any) -> None:
    row = admin.execute(
        "SELECT rolcanlogin FROM pg_roles WHERE rolname = 'payables_owner'"
    ).fetchone()
    assert row == {"rolcanlogin": False}


def test_t1_02_members_of_nothing(admin: Any) -> None:
    rows = admin.execute(
        "SELECT m.rolname AS member, g.rolname AS of FROM pg_auth_members x"
        " JOIN pg_roles m ON m.oid = x.member JOIN pg_roles g ON g.oid = x.roleid"
    ).fetchall()
    ours = [r for r in rows if r["member"] in ROLES or r["of"] in ROLES]
    assert ours == []


def test_t1_02_owners(admin: Any) -> None:
    rows = admin.execute(
        "SELECT r.rolname AS owner, c.relname AS name FROM pg_class c"
        " JOIN pg_namespace n ON n.oid = c.relnamespace JOIN pg_roles r ON r.oid = c.relowner"
        " WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p', 'v', 'm', 'S')"
    ).fetchall()
    assert {r["owner"] for r in rows} == {"payables_owner"}
    assert {r["name"] for r in rows} == {*TENANT_TABLES, "audit_head"}
    owned = admin.execute(
        "SELECT d.deptype FROM pg_shdepend d JOIN pg_roles r ON r.oid = d.refobjid"
        " WHERE r.rolname = 'payables_app' AND d.deptype = 'o' AND d.dbid = "
        " (SELECT oid FROM pg_database WHERE datname = current_database())"
    ).fetchall()
    assert owned == [], "owner of nothing"


def test_t1_02_grants_of_the_application(admin: Any) -> None:
    found = of(grants(admin), "payables_app")
    tables = {(tab, what) for tab, what, col in found if col == ""}
    expected = {(t, "SELECT") for t in (*TENANT_TABLES, "audit_head")}
    expected |= {(t, "INSERT") for t in INSERTS}
    assert tables - {("audit_head", "UPDATE")} == expected
    columns = {(tab, what, col) for tab, what, col in found if col}
    assert {what for _, what, _ in columns} == {"UPDATE"}
    assert {tab for tab, _, _ in columns} - {"audit_head"} == UPDATES
    for tab, _, col in columns:
        assert col not in ("tenant", "id", "idp_sub", "session_uid"), (tab, col)
    heads = [g for g in found if g[0] == "audit_head" and g[1] == "UPDATE"]
    assert heads, "the chain has to move"


def test_t1_02_grants_of_the_other_roles(admin: Any) -> None:
    found = grants(admin)
    assert of(found, "payables_respond") == {
        ("app_user", "SELECT", ""),
        ("session_seen", "SELECT", ""),
        ("app_user", "UPDATE", "sessions_valid_after"),
    }
    assert of(found, "collector_ro") == {("audit_event", "SELECT", "")}
    assert of(found, "harness_ro") == {(t, "SELECT", "") for t in (*TENANT_TABLES, "audit_head")}
    lookup = of(found, "payables_lookup")
    assert {what for _, what, _ in lookup} == {"SELECT"}
    assert all(col for _, _, col in lookup), "columns, not tables"
    assert {who for who, *_ in found} == ROLES - {"payables_owner"}


def test_t1_02_schema_and_database(admin: Any) -> None:
    for role in ROLES - {"payables_owner"}:
        row = admin.execute(
            "SELECT has_schema_privilege(%(r)s, 'public', 'CREATE') AS make,"
            " has_database_privilege(%(r)s, current_database(), 'CREATE') AS schemas,"
            " has_database_privilege(%(r)s, current_database(), 'TEMP') AS temp",
            {"r": role},
        ).fetchone()
        assert row == {"make": False, "schemas": False, "temp": False}, role


# T1.06 ------------------------------------------------------------------------------------------


def test_t1_06_exactly_two_functions(admin: Any) -> None:
    rows = admin.execute(
        """
        SELECT p.proname AS name, p.prosecdef AS definer, p.proconfig AS config,
               r.rolname AS owner, r.rolcanlogin AS login,
               pg_get_function_arguments(p.oid) AS args, pg_get_function_result(p.oid) AS result,
               p.proacl::text AS acl
        FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
        JOIN pg_roles r ON r.oid = p.proowner
        WHERE n.nspname NOT IN ('pg_catalog', 'information_schema') ORDER BY p.proname
        """
    ).fetchall()
    assert [r["name"] for r in rows] == ["owner_of", "who"]
    for row in rows:
        assert row["definer"] is True
        assert row["owner"] == "payables_lookup"
        assert row["login"] is False
        assert len(row["config"]) == 1
        setting = row["config"][0]
        assert setting.startswith("search_path=")
        path = [p.strip().strip('"') for p in setting.partition("=")[2].split(",")]
        assert path[0] == "pg_catalog"
        assert "public" not in path, "no schema in which somebody else could create"
    assert rows[0]["result"] == "text", "owner_of returns no other column"
    result = rows[1]["result"]
    assert result.startswith("TABLE(")
    columns = [part.split()[0] for part in result[len("TABLE(") : -1].split(", ")]
    assert len(columns) == 5
    assert set(columns[1:]) == {"tenant", "roles", "disabled", "sessions_valid_after"}


def test_t1_06_who_may_call_them(admin: Any) -> None:
    for role in ROLES:
        for function in ("who(text)", "owner_of(text, text)"):
            row = admin.execute(
                "SELECT has_function_privilege(%s, %s, 'EXECUTE') AS may", (role, function)
            ).fetchone()
            assert row["may"] is (role in ("payables_app", "payables_lookup")), (role, function)


def test_t1_06_what_they_answer(database: TestDatabase) -> None:
    ids = {
        kind: database.rows(f"SELECT id FROM {table} WHERE tenant = 't2' ORDER BY id LIMIT 1")
        for kind, table in (("invoice", "invoice"), ("vendor", "vendor"), ("file", "attachment"))
    }
    with database.role("payables_app") as conn:
        row = conn.execute("SELECT * FROM who('u-t1-dual')").fetchone()
        assert row is not None
        assert sorted(row.pop("roles")) == ["approver", "clerk"]
        assert sorted(map(str, row.values())) == sorted(["u-t1-dual", "t1", "False", "0"])
        assert conn.execute("SELECT * FROM who('nobody')").fetchall() == []
        assert conn.execute("SELECT * FROM who(NULL)").fetchall() == []
        for kind, rows in ids.items():
            answer = conn.execute("SELECT owner_of(%s, %s) AS t", (kind, rows[0]["id"])).fetchone()
            assert answer == {"t": "t2"}, kind
        for kind, name in (("invoice", "none"), ("nothing", "x"), ("user", "none")):
            answer = conn.execute("SELECT owner_of(%s, %s) AS t", (kind, name)).fetchone()
            assert answer == {"t": None}
        assert conn.execute("SELECT owner_of('user', 'u-t3-admin') AS t").fetchone() == {"t": "t3"}


def test_t1_06_an_id_in_two_tenants_is_the_callers_own(database: TestDatabase) -> None:
    with database.admin() as conn:
        for tenant in ("t1", "t2", "t3"):
            conn.execute("INSERT INTO vendor VALUES (%s, 'shared', 'n', 'a', false)", (tenant,))
    with database.role("payables_app") as conn:
        for tenant in ("t1", "t2", "t3"):
            conn.execute("SELECT set_config('app.tenant', %s, true)", (tenant,))
            found = conn.execute("SELECT owner_of('vendor', 'shared') AS t").fetchone()
            assert found == {"t": tenant}


def test_t1_06_the_lookup_role_is_out_of_reach(database: TestDatabase) -> None:
    with database.role("payables_app") as conn:
        for statement in ("SET ROLE payables_lookup", "SET ROLE payables_owner"):
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                conn.execute(statement)
            conn.rollback()
