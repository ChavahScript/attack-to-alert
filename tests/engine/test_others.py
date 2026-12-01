"""T4.21, T4.22: engines by others, as pinned, against the definition. Each known difference of
`engine/DIFFERENCES.md` is asserted, so that a new release that closes one turns a test red."""

from __future__ import annotations

import importlib.util
import json
from itertools import groupby
from pathlib import Path
from random import Random
from typing import Any

import pytest
import yaml

from engine.oracle import Event, firing_points
from evalkit import others
from evalkit.streams import BASE, KINDS, STEPS, Shape, random_batch, random_shape
from tests.engine.cases import BASE as SECONDS
from tests.engine.cases import CX, CX_TRUTH, DX, MX, MX_EVENT, events

try:
    BINARY: Path | None = others.rsigma_binary()
except LookupError:
    BINARY = None
rsigma = pytest.mark.skipif(
    BINARY is None or not BINARY.exists(), reason="uv run python -m tools.fetch_rsigma"
)
pysigma = pytest.mark.skipif(
    importlib.util.find_spec("sigma") is None, reason="uv sync --group engine-diff"
)

BATCHES, STREAMS = 4, 25  # for each kind; `make engine-diff` runs 3,000 streams


def batches(kind: str) -> list[tuple[Shape, list[Event]]]:
    draw = Random(f"4.21 {kind}")
    shapes = [random_shape(draw, kind) for _ in range(BATCHES)]
    return [(s, random_batch(draw, s, STREAMS)) for s in shapes]


def definition(shape: Shape, batch: list[Event]) -> others.Found:
    return {(p.group[0], p.time) for p in firing_points(shape.rule, batch)}


def last_steps(shape: Shape, batch: list[Event]) -> others.Found:
    """Where an ordered rule may fire. The other engines also repeat an alert at earlier steps."""
    if shape.kind != "temporal_ordered":
        return {(str(e.fields["actor_uid"]), e.time) for e in batch}
    last = STEPS[shape.steps - 1]
    return {
        (str(e.fields["actor_uid"]), e.time) for e in batch if e.fields["activity_name"] == last
    }


def strictly_increasing(shape: Shape, batch: list[Event]) -> others.Found:
    """The meaning of an ordered rule if equal times were not in order."""
    names, out = STEPS[: shape.steps], set()
    key = lambda e: str(e.fields["actor_uid"])  # noqa: E731
    for group, found in groupby(sorted(batch, key=key), key=key):
        times = {n: [] for n in names} | {"": []}
        for e in found:
            times.setdefault(str(e.fields["activity_name"]), []).append(e.time)
        for end in times[names[-1]]:
            at = end - shape.window - 1
            for n in names:
                at = min((t for t in times[n] if at < t <= end), default=end + 1)
            if at <= end:
                out.add((group, end))
    return out


@rsigma
@pytest.mark.parametrize("kind", KINDS)
def test_t4_21_rsigma_in_order(kind: str, tmp_path: Path) -> None:
    fired = 0
    for shape, batch in batches(kind):
        found = others.rsigma_points(shape.text, batch, tmp_path)
        assert found & last_steps(shape, batch) == definition(shape, batch)
        fired += len(found)
    assert fired > 20


@rsigma
def test_rsigma_repeats_an_ordered_alert_at_an_earlier_step(tmp_path: Path) -> None:
    shape = Shape("temporal_ordered", 60_000, 1, 2)
    create, edit, again = STEPS[0], STEPS[1], STEPS[0]
    names = [create, edit, again]
    batch = [
        Event(str(i), "api", BASE + i * 1000, BASE + i * 1000, fields(n, BASE + i * 1000))
        for i, n in enumerate(names)
    ]
    assert definition(shape, batch) == {("g", BASE + 1000)}
    found = others.rsigma_points(shape.text, batch, tmp_path)
    assert found == {("g", BASE + 1000), ("g", BASE + 2000)}


def fields(name: str, time: int, **more: Any) -> dict[str, Any]:
    return {"activity_name": name, "actor_uid": "g", "time": time, **more}


@rsigma
@pytest.mark.parametrize(
    "second, ours, theirs",
    [({}, False, False), ({"client": None}, False, True), ({"client": ""}, False, True)],
    ids=["missing", "null", "empty"],
)
def test_rsigma_counts_null_and_empty_as_values(
    second: dict[str, Any], ours: bool, theirs: bool, tmp_path: Path
) -> None:
    """SPEC 10.4: a field that is missing, null or empty adds no value."""
    shape = Shape("value_count", 60_000, 2, 2)
    batch = [
        Event(str(i), "api", BASE, BASE, fields("invoice.read", BASE, **more))
        for i, more in enumerate(({"client": "x"}, second))
    ]
    assert bool(definition(shape, batch)) is ours
    assert bool(others.rsigma_points(shape.text, batch, tmp_path)) is theirs


@rsigma
@pytest.mark.parametrize("ident", [f"DX{n:02}" for n in (1, 2, 3, 4, 5, 8, 9, 10, 11, 12, 31)])
def test_rsigma_on_the_worked_examples(ident: str, tmp_path: Path) -> None:
    (case,) = [c for c in DX if c.id == ident]
    found = others.rsigma_points(case.rule, events(case.arrivals, SECONDS), tmp_path)
    assert {t // 1000 - SECONDS for _, t in found} == set(case.points)


RSIGMA_ACCEPTS = {"MX29", "MX30", "MX36", "CX17"}
RSIGMA_MATCHES = {"MX17": True, "MX26": True, "MX35": True}


@rsigma
def test_rsigma_matcher_and_conditions(tmp_path: Path) -> None:
    """The rows on which RSigma reads a selection or a condition in another way (SPEC 10.11)."""
    for ident, text, expected in MX:
        loaded, found = ask(tmp_path, {"sel": yaml.safe_load(text), "condition": "sel"}, MX_EVENT)
        assert loaded, ident
        if expected == "load error":
            assert ident in RSIGMA_ACCEPTS
        else:
            assert found is RSIGMA_MATCHES.get(ident, expected), ident
    for ident, text, expected in CX:
        parts = {n: {n: "1"} for n in CX_TRUTH}
        event = {n: "1" for n, true in CX_TRUTH.items() if true}
        loaded, found = ask(tmp_path, {**parts, "condition": text}, event)
        if expected == "load error":
            assert loaded is (ident in RSIGMA_ACCEPTS), ident
        else:
            assert loaded, ident
            assert found is expected, ident


def ask(folder: Path, detection: dict[str, Any], event: dict[str, Any]) -> tuple[bool, bool]:
    """Was the rule loaded, and did it match? RSigma skips a rule it cannot parse, exit code 0."""
    always = {"sel": {"always": "1"}, "condition": "sel"}
    docs = [
        {"title": t, "logsource": {"product": "payables"}, "level": "low", "detection": d}
        for t, d in (("asked", detection), ("control", always))
    ]
    path = folder / "asked.yml"
    path.write_text(yaml.safe_dump_all(docs, sort_keys=False), encoding="utf-8")
    titles = [a["rule_title"] for a in others.rsigma_lines(path, [{**event, "always": "1"}])]
    assert "control" in titles
    return loads(path), "asked" in titles


def loads(path: Path) -> bool:
    import subprocess

    done = subprocess.run(
        [str(BINARY), "rule", "validate", str(path)], capture_output=True, text=True, check=False
    )
    counts = [int(line.split()[-1]) for line in done.stdout.splitlines() if "errors:" in line]
    assert len(counts) == 2, done.stdout
    return sum(counts) == 0


@pysigma
@pytest.mark.parametrize("kind", ["event_count", "value_count"])
def test_t4_22_pysigma_counts(kind: str) -> None:
    fired = 0
    for shape, batch in batches(kind):
        found = others.pysigma_points(shape.text, batch)
        assert found == definition(shape, batch)
        fired += len(found)
    assert fired > 20


@pysigma
def test_t4_22_pysigma_ordered_differs_only_on_ties() -> None:
    lost = 0
    for shape, batch in batches("temporal_ordered"):
        found = others.pysigma_points(shape.text, batch) & last_steps(shape, batch)
        assert found == strictly_increasing(shape, batch)
        assert found <= definition(shape, batch)
        lost += len(definition(shape, batch) - found)
    assert lost > 0


@pysigma
def test_pysigma_folds_the_case_of_groups_and_values() -> None:
    """SPEC 10.4 compares groups and values as text, so `A` and `a` are two."""
    count = Shape("event_count", 60_000, 2, 2)
    batch = [
        Event(g, "api", BASE, BASE, {**fields("invoice.read", BASE), "actor_uid": g}) for g in "Aa"
    ]
    assert definition(count, batch) == set()
    assert len(others.pysigma_points(count.text, batch)) == 1
    distinct = Shape("value_count", 60_000, 2, 2)
    batch = [
        Event(v, "api", BASE, BASE, fields("invoice.read", BASE, client=v)) for v in ("X", "x")
    ]
    assert len(definition(distinct, batch)) == 1
    assert others.pysigma_points(distinct.text, batch) == set()


@pysigma
def test_rules_load_in_pysigma() -> None:
    """Every rule without one of our two extensions, and the steps of the others."""
    from sigma.collection import SigmaCollection

    for path in sorted((others.ROOT / "rules").glob("R*.yml")):
        docs = list(yaml.safe_load_all(path.read_text(encoding="utf-8")))
        plain = [d for d in docs if not any(k.startswith("x-") for k in d)]
        if plain:
            rules = SigmaCollection.from_dicts(plain)
            assert rules.errors == []
            assert len(rules.rules) == len(plain)
            assert all(r.errors == [] for r in rules.rules)


def test_the_counts_of_differences_md_are_the_measured_ones() -> None:
    """Every row of the delivery table stands in `results/engine-diff.json`, and the versions too."""
    page = (others.ROOT / "engine" / "DIFFERENCES.md").read_text(encoding="utf-8")
    result = json.loads((others.ROOT / "results" / "engine-diff.json").read_text(encoding="utf-8"))
    for row, n in result["delivery"].items():
        cells = [n[k] for k in ("engine", "engine before backfill", "BL1 time bins", "BL2 RSigma")]
        line = " | ".join(f"{missed}, {false}" for missed, false in cells)
        assert f"| {row} | {n['matches']} | {line} |" in page
    assert f"RSigma {result['versions']['RSigma']}" in page
    assert all(c["engine: differences"] == 0 for c in result["in_order"].values())
    assert all(c["RSigma: differences"] == 0 for c in result["in_order"].values())
    assert all(c["SQLite: other differences"] == 0 for c in result["in_order"].values())
    assert sum(c["streams"] for c in result["in_order"].values()) >= 3_000
