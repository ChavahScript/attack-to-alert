"""Measured blast (SPEC 12.3) from the runs of the table. Typed nowhere, read from results/."""

from __future__ import annotations

import csv
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

ADMIN_RIGHTS = {"S03"}
LOG_INTEGRITY = {"S06"}
PAIR = {"PAIR1": ("C01", "C02")}


@dataclass(frozen=True)
class Measured:
    before: int | None
    after: int | None
    before_runs: tuple[str, ...] = ()
    after_runs: tuple[str, ...] = ()
    quick: bool = False


def blast_of(run: Mapping[str, str]) -> int:
    """0 if the attack did not work; 2 for several tenants, rights or log integrity; else 1."""
    if run["outcome"] != "worked":
        return 0
    if run["scenario"][:3] in ADMIN_RIGHTS | LOG_INTEGRITY:
        return 2
    return 2 if int(run["tenants"] or 0) > 1 else 1


def read(results: Path) -> tuple[list[dict[str, str]], bool]:
    """The runs of the full table, or else of the quick one; and whether it was the quick one."""
    for path, quick in ((results / "rows.csv", False), (results / "quick" / "rows.csv", True)):
        if path.exists():
            with path.open(encoding="utf-8", newline="") as file:
                return list(csv.DictReader(file)), quick
    return [], False


def measure(
    runs: Sequence[Mapping[str, str]],
    scenarios: Sequence[str],
    controls: Sequence[str],
    quick: bool,
) -> Measured:
    """Largest blast with a key control off, and largest on `main`. No run: not measured."""
    usable = [
        r for r in runs if r["scenario"] in scenarios and r["outcome"] in ("worked", "blocked")
    ]
    off = [
        r for r in usable
        if r["kind"] == "off" and set(PAIR.get(r["row"], (r["control"],))) & set(controls)
    ]  # fmt: skip
    main = [r for r in usable if r["kind"] == "twin"]
    return Measured(
        max((blast_of(r) for r in off), default=None),
        max((blast_of(r) for r in main), default=None),
        tuple(sorted(r["run"] for r in off)),
        tuple(sorted(r["run"] for r in main)),
        quick,
    )
