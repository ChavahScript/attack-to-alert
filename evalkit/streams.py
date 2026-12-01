"""Rules and random event streams for comparing engines (docs/TESTING.md section 6).

Pure apart from the random generator that is handed in. One activity name for each side of a rule,
so that every engine matches single events in the same way and only windows are compared.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from random import Random
from typing import Any

import yaml

from engine.oracle import Event, Rule

# What each side of a rule looks for. An unrelated event matches none of them.
COUNTED, ABSENT, UNRELATED = "invoice.read", "invoice.search", "vendor.read"
STEPS = ("invoice.create", "invoice.edit", "invoice.submit", "invoice.approve")


def rule_text(
    kind: str,
    window: int = 60,
    threshold: int = 5,
    *,
    group_by: Sequence[str] = ("actor_uid",),
    steps: int = 2,
    report_by: Sequence[str] = (),
    service: str | None = "api",
    value_field: str = "client",
    aliases: dict[str, dict[str, str]] | None = None,
    **top: Any,
) -> str:
    """A rule file in the form of SPEC 10.1."""
    source = {"product": "payables"} | ({"service": service} if service else {})

    def step(name: str, activity: str) -> dict[str, Any]:
        chosen = {"use": {"activity_name": activity}, "condition": "use"}
        return {"title": name, "name": name, "logsource": source, "detection": chosen}

    outer: dict[str, Any] = {
        "title": "Test rule",
        "name": "test_rule",
        "status": "test",
        "description": "A rule of the test suite.",
        "author": "Attack-to-Alert",
        "license": "MIT",
        "level": "medium",
        **top,
    }
    if kind == "single":
        inner = []
        outer |= {"logsource": source, "detection": step("", COUNTED)["detection"]}
    elif kind.startswith("absent"):
        inner = [step("present_side", COUNTED), step("absent_side", ABSENT)]
        outer["x-absence"] = {
            "mode": kind.removeprefix("absent_"),
            "event": "present_side",
            "absent": "absent_side",
            "group-by": list(group_by),
            "timespan": f"{window}s",
        } | ({"report-by": list(report_by)} if report_by else {})
    else:
        names = [f"step_{i + 1}" for i in range(steps)] if kind == "temporal_ordered" else ["hit"]
        shown = STEPS if kind == "temporal_ordered" else (COUNTED,)
        inner = [step(n, a) for n, a in zip(names, shown, strict=False)]
        outer["correlation"] = {
            "type": kind,
            "rules": names,
            "group-by": list(group_by),
            "timespan": f"{window}s",
        }
        if aliases:
            outer["correlation"]["aliases"] = aliases
        if kind != "temporal_ordered":
            wanted = {"gte": threshold}
            if kind == "value_count":
                wanted["field"] = value_field
            outer["correlation"]["condition"] = wanted
    return yaml.safe_dump_all([*inner, outer], sort_keys=False)


# --------------------------------------------------------------------------- random rules, streams

BASE = 1_806_278_400_000
KINDS = ("event_count", "value_count", "temporal_ordered")


@dataclass(frozen=True)
class Shape:
    """One rule for the comparison, as a file and as the definition's own form. Times in ms."""

    kind: str
    window: int
    threshold: int
    steps: int

    @property
    def text(self) -> str:
        more = {"group_by": ("actor_uid",)}
        return rule_text(self.kind, self.window // 1000, self.threshold, steps=self.steps, **more)

    @property
    def rule(self) -> Rule:
        names = STEPS[: self.steps] if self.kind == "temporal_ordered" else (COUNTED,)
        tests = tuple((lambda e, n=n: e.fields["activity_name"] == n) for n in names)
        groups = (("actor_uid",),) * len(tests)
        return Rule("R99", self.kind, tests, groups, self.window, self.threshold, "client")


def random_shape(draw: Random, kind: str) -> Shape:
    window = draw.choice((5, 20, 60, 300)) * 1000
    most = 3 if kind == "value_count" else 4
    return Shape(kind, window, draw.randint(1, most), draw.randint(2, 4))


def random_stream(draw: Random, shape: Shape, start: int, prefix: str) -> list[Event]:
    """About ten events in order of time, whole seconds, with ties and exact window lengths."""
    names = STEPS[: shape.steps] if shape.kind == "temporal_ordered" else (COUNTED,)
    steps = [0, 0, 1000, 2000, shape.window // 4, shape.window - 1000, shape.window]
    steps = [s // 1000 * 1000 for s in [*steps, shape.window + 1000]]
    time, out = start, []
    for n in range(draw.randint(1, 14)):
        time += draw.choice(steps if draw.random() < 0.4 else steps[:5])
        fields: dict[str, Any] = {
            "uid": f"{prefix}-{n}",
            "time": time,
            "activity_name": draw.choice((*names, UNRELATED) if draw.random() < 0.2 else names),
            "actor_uid": f"{prefix}-{draw.choice('aab')}",
        }
        if draw.random() < 0.9:
            fields["client"] = draw.choice(("x", "x", "y", "z"))
        out.append(Event(fields["uid"], "api", time, time, fields))
    return out


def random_batch(draw: Random, shape: Shape, streams: int) -> list[Event]:
    """Streams one after another, far apart in time, each with group names of its own."""
    out: list[Event] = []
    start = BASE
    for n in range(streams):
        out += random_stream(draw, shape, start, f"s{n}")
        start = out[-1].time + 86_400_000 + 10 * shape.window
    return out
