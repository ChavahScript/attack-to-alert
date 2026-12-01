"""T2.10 (AP8): what row security shows equals what the function allows to be read."""

from __future__ import annotations

import random
from typing import Any

import pytest

from tests.security.allow_table import READERS
from tests.support import TestDatabase, needs

needs("payables/authz.py", "migrations/002_schema.sql")

from payables.authz import Principal, Resource, authorize  # noqa: E402

pytestmark = pytest.mark.db
DATASETS = 100
TENANTS = ("t1", "t2", "t3", "T1", "t1 ", "-")
READS = {
    "invoice": ("invoice.read", "invoice"),
    "vendor": ("vendor.read", "vendor"),
    "attachment": ("file.link", "file"),
}


def fill(conn: Any, rng: random.Random) -> None:
    number = 0

    def new_id() -> str:
        nonlocal number
        number += 1
        # Some ids exist in two tenants.
        return f"id-{rng.randrange(40)}" if rng.random() < 0.5 else f"row-{number}"

    for tenant in TENANTS:
        vendors = {new_id() for _ in range(rng.randrange(1, 5))}
        for vendor in vendors:
            conn.execute(
                "INSERT INTO vendor (tenant, id, name, account_token) VALUES (%s, %s, 'n', 'a')",
                (tenant, vendor),
            )
        invoices = {new_id() for _ in range(rng.randrange(0, 8))}
        for invoice in sorted(invoices):
            conn.execute(
                "INSERT INTO invoice (tenant, id, vendor_id, amount_cents, memo, state, touched_by)"
                " VALUES (%s, %s, %s, 1, 'm', %s, '{}')",
                (
                    tenant,
                    invoice,
                    rng.choice(sorted(vendors)),
                    rng.choice(["draft", "submitted", "approved", "rejected"]),
                ),
            )
        for invoice in sorted(invoices):
            if rng.random() < 0.5:
                # An attachment's id may be the same in two tenants, as its invoice's.
                conn.execute(
                    "INSERT INTO attachment VALUES (%s, %s, %s, 'x', 'h')",
                    (tenant, f"{invoice}-f", invoice),
                )


def test_t2_10_rows_visible_equal_rows_allowed(database: TestDatabase) -> None:
    compared = seen = 0
    for number in range(DATASETS):
        rng = random.Random(number)
        with database.role("payables_app") as reader, database.admin() as admin:
            admin.execute("TRUNCATE link_issue, attachment, bank_change, invoice, vendor")
            fill(admin, rng)
            everything = {
                table: admin.execute(f"SELECT * FROM {table}").fetchall() for table in READS
            }
            for tenant in (*TENANTS, "t9"):
                reader.execute("SELECT set_config('app.tenant', %s, true)", (tenant,))
                roles = frozenset({rng.choice(sorted(READERS))})
                person = Principal("u1", tenant, roles)
                for table, (action, kind) in READS.items():
                    visible = {
                        (r["tenant"], r["id"])
                        for r in reader.execute(f"SELECT tenant, id FROM {table}").fetchall()
                    }
                    allowed = {
                        (r["tenant"], r["id"])
                        for r in everything[table]
                        if authorize(
                            person,
                            action,
                            Resource(kind, r["tenant"], r["id"], r.get("state") or ""),
                        ).allow
                    }
                    if tenant == "-":
                        # The tenant of nobody: the function refuses it, rows of it do not exist
                        # outside `audit_event`.
                        assert allowed == set()
                        continue
                    assert visible == allowed, (number, tenant, table)
                    compared += 1
                    seen += len(visible)
                reader.rollback()
    assert compared == DATASETS * 6 * 3
    assert seen > 1000
