"""Seeded test data (SPEC 5.9): the same seed gives the same bytes.

Writes one SQL file, which the bootstrap superuser loads when a database is made, and the list of
canaries. Everything is generated; account tokens are marked as fake.
"""

from __future__ import annotations

import argparse
import hashlib
import sys
import uuid
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from random import Random
from typing import Any

TENANTS = ("t1", "t2", "t3")
ROLES = ("clerk", "approver", "admin", "auditor")
VENDORS_PER_TENANT = 10
STATES = ("draft",) * 100 + ("submitted",) * 80 + ("approved",) * 20

_FIRST = (
    "Amber",
    "Birch",
    "Cobalt",
    "Dune",
    "Elm",
    "Fjord",
    "Granite",
    "Harbor",
    "Iris",
    "Juniper",
)
_SECOND = ("Paper", "Freight", "Tools", "Print", "Textiles", "Foods", "Optics", "Glass")
_GOODS = ("toner", "pallets", "cleaning", "signage", "fasteners", "catering", "lenses", "packaging")


@dataclass(frozen=True)
class Person:
    tenant: str
    id: str
    roles: tuple[str, ...]


PEOPLE: tuple[Person, ...] = (
    *(Person(t, f"u-{t}-{r}", (r,)) for t in TENANTS for r in ROLES),
    Person("t1", "u-t1-dual", ("clerk", "approver")),
)


@dataclass
class Seed:
    """The rows of one seed, in the order in which they are loaded."""

    vendors: list[tuple[Any, ...]] = field(default_factory=list)
    invoices: list[tuple[Any, ...]] = field(default_factory=list)
    attachments: list[tuple[Any, ...]] = field(default_factory=list)
    canaries: list[str] = field(default_factory=list)


class _Maker:
    def __init__(self, seed: int) -> None:
        self._random = Random(seed)  # noqa: S311 - repeatable on purpose, guards nothing
        self._used: set[str] = set()
        self.out = Seed()

    def id(self) -> str:
        return str(uuid.UUID(int=self._random.getrandbits(128), version=4))

    def canary(self, tenant: str) -> str:
        while True:
            value = f"CANARY-{tenant}-{self._random.getrandbits(32):08x}"
            if value not in self._used:
                self._used.add(value)
                self.out.canaries.append(value)
                return value

    def pick(self, values: Sequence[str]) -> str:
        return values[self._random.randrange(len(values))]

    def cents(self) -> int:
        return self._random.randrange(1_000, 5_000_000)

    def tenant(self, tenant: str) -> None:
        vendors = []
        for _ in range(VENDORS_PER_TENANT):
            name = f"{self.pick(_FIRST)} {self.pick(_SECOND)} FAKE"
            vendors.append((tenant, self.id(), name, f"ACCT-FAKE-{self.canary(tenant)}"))
        self.out.vendors += vendors
        for number, state in enumerate(STATES, start=1):
            self.invoice(tenant, number, state, vendors[number % len(vendors)])

    def invoice(self, tenant: str, number: int, state: str, vendor: tuple[Any, ...]) -> None:
        invoice_id, amount = self.id(), self.cents()
        memo = f"Invoice {number:04d} {self.pick(_GOODS)} {self.canary(tenant)}"
        # Every tenth invoice of t1 was made by the person who is clerk and approver.
        maker = "u-t1-dual" if tenant == "t1" and number % 10 == 0 else f"u-{tenant}-clerk"
        approver = f"u-{tenant}-approver" if state == "approved" else None
        self.out.invoices.append(
            (tenant, invoice_id, vendor[1], amount, memo, state, (maker,), approver, 1)
        )
        text = (
            f"Attachment of invoice {number:04d}, amount {amount} cents, "
            f"bill@vendor.example, 192.0.2.{number % 250}, {self.canary(tenant)}"
        )
        digest = hashlib.sha256(text.encode()).hexdigest()
        self.out.attachments.append((tenant, self.id(), invoice_id, text, digest))


def make_seed(seed: int) -> Seed:
    maker = _Maker(seed)
    for tenant in TENANTS:
        maker.tenant(tenant)
    return maker.out


def _literal(value: Any) -> str:
    if value is None:
        return "NULL"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, tuple):
        return f"ARRAY[{', '.join(_literal(v) for v in value)}]::text[]"
    return "'" + str(value).replace("'", "''") + "'"


def _insert(table: str, columns: str, rows: Iterable[tuple[Any, ...]]) -> str:
    values = ",\n".join(f"({', '.join(_literal(v) for v in row)})" for row in rows)
    return f"INSERT INTO public.{table} ({columns}) VALUES\n{values};\n"


def to_sql(seed: Seed) -> str:
    people = [(p.tenant, p.id, p.id, p.roles) for p in PEOPLE]
    return "".join(
        (
            "BEGIN;\n",
            _insert("app_user", "tenant, id, idp_sub, roles", people),
            _insert("vendor", "tenant, id, name, account_token", seed.vendors),
            _insert(
                "invoice",
                "tenant, id, vendor_id, amount_cents, memo, state, touched_by, "
                "approved_by, version",
                seed.invoices,
            ),
            _insert("attachment", "tenant, id, invoice_id, text, sha256", seed.attachments),
            "COMMIT;\n",
        )
    )


def canary_list(seed: Seed) -> str:
    return "".join(f"{c}\n" for c in seed.canaries)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seed", type=int, required=True)
    parser.add_argument("--sql", type=Path, default=Path("lab/run/seed.sql"))
    parser.add_argument("--canaries", type=Path, default=Path("lab/run/canaries.txt"))
    args = parser.parse_args(argv)
    seed = make_seed(args.seed)
    for path, text in ((args.sql, to_sql(seed)), (args.canaries, canary_list(seed))):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    print(
        f"seed {args.seed}: {len(PEOPLE)} people, {len(seed.vendors)} vendors, "
        f"{len(seed.invoices)} invoices, {len(seed.attachments)} attachments, "
        f"{len(seed.canaries)} canaries"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
