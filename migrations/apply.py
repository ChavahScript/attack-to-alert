"""Roles, schema and seed for a database that this project may use (tests, CI).

The containers of `lab/compose.yaml` run the same SQL files through the image's init folder; this
module is for a server that is already up. It never drops anything it did not create.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import os
import sys
from pathlib import Path

import psycopg
from psycopg import sql
from psycopg.conninfo import conninfo_to_dict, make_conninfo

HERE = Path(__file__).resolve().parent
DEV_SECRETS = HERE.parent / "lab" / "run" / "dev" / "secrets"
LOGIN_ROLES = ("payables_app", "payables_respond", "collector_ro", "harness_ro")


def derived_passwords(admin_dsn: str) -> dict[str, str]:
    """Role passwords for a throwaway server: the same for every process that knows the admin's."""
    secret = str(conninfo_to_dict(admin_dsn).get("password") or "")
    if not secret:
        raise ValueError("the admin connection needs a password")
    return {
        role: hmac.new(secret.encode(), f"a2a|{role}".encode(), hashlib.sha256).hexdigest()
        for role in LOGIN_ROLES
    }


def passwords_from(folder: Path) -> dict[str, str]:
    return {role: (folder / f"{role}.password").read_text().strip() for role in LOGIN_ROLES}


def open_cluster() -> tuple[str, dict[str, str]] | None:
    """Admin connection and role passwords of the server that tests may use, or None.

    `A2A_ADMIN_DSN` names a throwaway server (CI): roles are made and their passwords derived.
    Without it the development profile answers, whose roles and passwords are left as they are.
    """
    admin = os.environ.get("A2A_ADMIN_DSN")
    if admin:
        passwords = derived_passwords(admin)
        ensure_roles(admin, passwords)
        return admin, passwords
    if not (DEV_SECRETS / "postgres.password").exists():
        return None
    secret = (DEV_SECRETS / "postgres.password").read_text().strip()
    admin = make_conninfo(
        host="127.0.0.1", port=5434, user="postgres", dbname="postgres", password=secret,
        connect_timeout=3,
    )  # fmt: skip
    try:
        with psycopg.connect(admin):
            pass
    except psycopg.OperationalError:
        return None
    return admin, passwords_from(DEV_SECRETS)


def ensure_roles(admin_dsn: str, passwords: dict[str, str]) -> None:
    with psycopg.connect(admin_dsn, autocommit=True) as conn:
        # Two test sessions may start at the same moment; role changes are cluster-wide.
        conn.execute("SELECT pg_advisory_lock(hashtext('a2a.roles'))")
        conn.execute((HERE / "001_roles.sql").read_bytes())
        for role, password in passwords.items():
            conn.execute(
                sql.SQL("ALTER ROLE {} PASSWORD {}").format(
                    sql.Identifier(role), sql.Literal(password)
                )
            )


def create_database(admin_dsn: str, name: str, schema: Path = HERE / "002_schema.sql") -> str:
    """Make a new database with the schema and return its admin DSN."""
    with psycopg.connect(admin_dsn, autocommit=True) as conn:
        conn.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(name)))
    dsn = make_conninfo(admin_dsn, dbname=name)
    with psycopg.connect(dsn, autocommit=True) as conn:
        conn.execute(schema.read_bytes())
    return dsn


def copy_database(admin_dsn: str, template: str, name: str) -> None:
    """A copy of `template`, with the rights on the database itself, which a copy leaves out."""
    with psycopg.connect(admin_dsn, autocommit=True) as conn:
        conn.execute(
            sql.SQL("CREATE DATABASE {} TEMPLATE {} STRATEGY FILE_COPY").format(
                sql.Identifier(name), sql.Identifier(template)
            )
        )
        conn.execute(sql.SQL("REVOKE ALL ON DATABASE {} FROM PUBLIC").format(sql.Identifier(name)))
        conn.execute(
            sql.SQL("GRANT CONNECT ON DATABASE {} TO {}").format(
                sql.Identifier(name), sql.SQL(", ").join(map(sql.Identifier, LOGIN_ROLES))
            )
        )


def drop_database(admin_dsn: str, name: str) -> None:
    with psycopg.connect(admin_dsn, autocommit=True) as conn:
        conn.execute(
            sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(name))
        )


def role_dsn(admin_dsn: str, role: str, password: str) -> str:
    return make_conninfo(admin_dsn, user=role, password=password)


def main() -> int:
    parser = argparse.ArgumentParser(description="Create a database with roles and schema.")
    parser.add_argument("name", help="name of the new database")
    args = parser.parse_args()
    cluster = open_cluster()
    if cluster is None:
        print("no database: make dev-up, or set A2A_ADMIN_DSN", file=sys.stderr)
        return 69
    create_database(cluster[0], args.name)
    return 0


if __name__ == "__main__":
    sys.exit(main())
