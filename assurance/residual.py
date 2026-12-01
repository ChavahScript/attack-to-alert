"""Inherent and residual risk (SPEC 12.3). Computed, never typed. Pure."""

from __future__ import annotations

from collections.abc import Sequence

from assurance.status import Status

LEVELS = ("LOW", "MODERATE", "HIGH")

# position (0 host or database administrator, 1 valid account or stolen token, 2 anyone who can
# reach the API) and blast (0 nothing, 1 one tenant or one step, 2 several or administrator rights)
INHERENT = {
    (0, 0): "LOW", (0, 1): "LOW", (0, 2): "MODERATE",
    (1, 0): "LOW", (1, 1): "MODERATE", (1, 2): "HIGH",
    (2, 0): "LOW", (2, 1): "HIGH", (2, 2): "HIGH",
}  # fmt: skip


def inherent(position: int, blast: int) -> str:
    return INHERENT[position, blast]


def residual(
    level: str, key_statuses: Sequence[Status], before: int | None, after: int | None
) -> str:
    """Lower than `level` only with key controls, all PASSING, and a measured drop in blast."""
    passing = [s == Status.PASSING for s in key_statuses]
    if not passing or not all(passing) or before is None or after is None or after >= before:
        return level
    steps = 2 if after == 0 else 1
    return LEVELS[max(0, LEVELS.index(level) - steps)]
