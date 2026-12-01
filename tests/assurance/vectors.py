"""The examples of SPEC 12.2 to 12.4 as data, and runners that take the module they are run on.

A runner returns the ids that failed, so that the same examples judge the module and its mutants.
"""

from __future__ import annotations

from typing import Any

NOW = 1_000_000
POPULATION = 17
MAX_AGE = 259_200


def record(**changes: Any) -> dict[str, Any]:
    base = {
        "control": "C01",
        "kind": "behaviour",
        "result": "pass",
        "at": 990_000,
        "digest": "d1",
        "population": 17,
        "tested": 17,
        "exceptions": 0,
        "env": "ci",
    }
    return base | changes


# id, records, today's population, status
SX: list[tuple[str, list[dict[str, Any]], int, str]] = [
    ("SX01", [], 17, "NOT_EVIDENCED"),
    ("SX02", [record()], 17, "PASSING"),
    ("SX03", [record(digest="d0")], 17, "STALE_CHANGED"),
    ("SX04", [record(result="fail", at=980_000), record()], 17, "FAILING"),
    ("SX05", [record(result="fail", at=980_000, digest="d0"), record()], 17, "PASSING"),
    ("SX06", [record(kind="static")], 17, "NOT_EVIDENCED"),
    ("SX07", [record(tested=16)], 17, "PARTIAL"),
    ("SX08", [record(population=16, tested=16)], 17, "PARTIAL"),
    ("SX09", [record(population=0, tested=0)], 0, "NO_POPULATION"),
    ("SX10", [record(population=0, tested=0)], 17, "NO_POPULATION"),
    ("SX11", [record()], 0, "NO_POPULATION"),
    ("SX12", [record(at=740_800)], 17, "PASSING"),
    ("SX13", [record(at=740_799)], 17, "STALE_OLD"),
    ("SX14", [record(), record(result="error", at=995_000)], 17, "NOT_EVIDENCED"),
    ("SX15", [record(result="error"), record(at=995_000)], 17, "PASSING"),
    ("SX16", [record(), record(result="not_run")], 17, "NOT_EVIDENCED"),
    ("SX17", [record(exceptions=1)], 17, "FAILING"),
    ("SX18", [record(env="local")], 17, "NOT_EVIDENCED"),
    ("SX19", [record(at=1_000_050)], 17, "NOT_EVIDENCED"),
    ("SX20", [record(control="C02")], 17, "NOT_EVIDENCED"),
    ("SX21", [record(), record(kind="static", result="fail")], 17, "PASSING"),
]

# Not in the specification's list: the inventory lost an item. Without it the first half of rule 6
# could be left out and no example would notice, because SX08 is also a partial test.
MORE = [("shrunk inventory", [record(population=18, tested=18)], 17, "PARTIAL")]

# id, level, key statuses, blast before, blast after, residual
RX: list[tuple[str, str, list[str], int | None, int | None, str]] = [
    ("RX01", "HIGH", ["PASSING"], 2, 1, "MODERATE"),
    ("RX02", "HIGH", ["PASSING", "PASSING"], 2, 0, "LOW"),
    ("RX03", "HIGH", ["PASSING", "STALE_OLD"], 2, 0, "HIGH"),
    ("RX04", "HIGH", [], 2, 0, "HIGH"),
    ("RX05", "MODERATE", ["PASSING"], 1, 1, "MODERATE"),
    ("RX06", "MODERATE", ["PASSING"], 1, 0, "LOW"),
    ("RX07", "HIGH", ["PASSING"], 2, None, "HIGH"),
    ("RX08", "LOW", ["PASSING"], 1, 0, "LOW"),
    ("RX09", "HIGH", ["PASSING"], 1, 2, "HIGH"),
    ("RX10", "MODERATE", ["PASSING"], 2, 0, "LOW"),
]

# position, blast 0, blast 1, blast 2
NINE = [
    (0, "LOW", "LOW", "MODERATE"),
    (1, "LOW", "MODERATE", "HIGH"),
    (2, "LOW", "HIGH", "HIGH"),
]


def evaluate(
    module: Any,
    records: list[dict[str, Any]],
    *,
    now: int = NOW,
    digest: str = "d1",
    env: str = "ci",
    population: int = POPULATION,
    need: str = "behaviour",
    min_tested: int = 0,
) -> str:
    control = module.Control("C01", need, MAX_AGE, min_tested)
    made = [module.Record(**r) for r in records]
    return str(module.status(control, made, now, digest, env, population))


def failing_sx(module: Any) -> list[str]:
    return [
        name
        for name, records, population, want in SX + MORE
        if evaluate(module, records, population=population) != want
        or evaluate(module, records[::-1], population=population) != want
    ]


def residual_of(module: Any, row: tuple[Any, ...]) -> str:
    """The answer, or what went wrong: a comparison with a missing measurement may raise."""
    _, level, statuses, before, after, _ = row
    try:
        return str(module.residual(level, statuses, before, after))
    except TypeError as error:
        return type(error).__name__


def failing_rx(module: Any) -> list[str]:
    return [row[0] for row in RX if residual_of(module, row) != row[-1]]
