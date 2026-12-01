"""From policy statement to control to test (SPEC 12.4). Pure."""

from __future__ import annotations

from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass

from assurance.status import Status


@dataclass(frozen=True)
class Statement:
    id: str
    controls: tuple[str, ...] = ()
    unenforced: str = ""  # the reason behind the word UNENFORCED


@dataclass(frozen=True)
class Trace:
    unknown: tuple[tuple[str, str], ...]  # statement, control that does not exist
    unexplained: tuple[str, ...]  # statements with neither a control nor a reason
    unnamed: tuple[str, ...]  # controls that no statement names
    missing: tuple[tuple[str, str], ...]  # control, test that does not exist
    enforced: int
    total: int


def trace(
    statements: Sequence[Statement],
    controls: Mapping[str, Sequence[str]],  # control -> tests it names
    tests: Collection[str],
    statuses: Mapping[str, Status],
) -> Trace:
    named = {c for s in statements for c in s.controls}
    passing = {c for c in controls if statuses.get(c) == Status.PASSING}
    return Trace(
        tuple((s.id, c) for s in statements for c in s.controls if c not in controls),
        tuple(s.id for s in statements if not s.controls and not s.unenforced.strip()),
        tuple(c for c in controls if c not in named),
        tuple((c, t) for c, names in controls.items() for t in names if t not in tests),
        sum(bool(passing.intersection(s.controls)) for s in statements),
        len(statements),
    )
