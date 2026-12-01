"""Status of a control from its evidence (SPEC 12.2). Pure: no clock, no files, no network.

Eight ordered rules, the first that holds is the answer. A value that is not known counts against
the control: a kind that is not in the list never counts, a result that is not `pass` is no pass.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from enum import StrEnum

KINDS = ("document", "static", "live", "behaviour")  # weakest first
ENVS = ("ci", "lab")  # `local` never counts
RESULTS = ("pass", "fail", "error", "not_run")


class Status(StrEnum):
    NOT_EVIDENCED = "NOT_EVIDENCED"
    STALE_CHANGED = "STALE_CHANGED"
    FAILING = "FAILING"
    NO_POPULATION = "NO_POPULATION"
    PARTIAL = "PARTIAL"
    STALE_OLD = "STALE_OLD"
    PASSING = "PASSING"


@dataclass(frozen=True)
class Control:
    id: str
    need: str
    max_age: int
    min_tested: int = 0  # 0: everything


@dataclass(frozen=True)
class Record:
    control: str
    kind: str
    result: str
    at: int
    digest: str
    population: int
    tested: int
    exceptions: int
    env: str


def counts(control: Control, record: Record, now: int, env: str) -> bool:
    """Rule 1: this control, this env, finished, and of a kind that is strong enough."""
    if record.control != control.id or record.env != env or env not in ENVS or record.at > now:
        return False
    if record.kind not in KINDS or control.need not in KINDS:
        return False
    return KINDS.index(record.kind) >= KINDS.index(control.need)


def status(
    control: Control, records: Iterable[Record], now: int, digest: str, env: str, population: int
) -> Status:
    kept = [r for r in records if counts(control, r, now, env)]
    if not kept:
        return Status.NOT_EVIDENCED
    kept = [r for r in kept if r.digest == digest]
    if not kept:
        return Status.STALE_CHANGED
    if any(r.result == "fail" or r.exceptions for r in kept):
        return Status.FAILING
    # Several may have finished in the same second; then the worst of them is the newest.
    newest = [r for r in kept if r.at == max(k.at for k in kept)]
    if any(r.result != "pass" for r in newest):
        return Status.NOT_EVIDENCED
    if population <= 0 or any(r.population <= 0 for r in newest):
        return Status.NO_POPULATION
    needed = control.min_tested or population
    if any(r.population != population or r.tested < needed for r in newest):
        return Status.PARTIAL
    if any(now - r.at > control.max_age for r in newest):
        return Status.STALE_OLD
    return Status.PASSING
