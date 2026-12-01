"""Rules and random event streams for comparing engines (docs/TESTING.md section 6).

Pure apart from the random generator that is handed in. One activity name for each side of a rule,
so that every engine matches single events in the same way and only windows are compared.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

import yaml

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
        if kind != "temporal_ordered":
            wanted = {"gte": threshold}
            if kind == "value_count":
                wanted["field"] = value_field
            outer["correlation"]["condition"] = wanted
    return yaml.safe_dump_all([*inner, outer], sort_keys=False)
