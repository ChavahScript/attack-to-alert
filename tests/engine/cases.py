"""The tables of SPEC 10.2, 10.3 and 10.10 as data, and how their rules and events are built.

Times are written in seconds, as in the tables, and handed out in milliseconds.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from typing import Any

import yaml

from engine.oracle import Event
from payables.events import event_uid, make_event

S = 1_000
BASE = 1_806_278_400  # SPEC 1.1: time zero of the examples, in seconds

# What each side of a rule looks for. An unrelated event matches none of them.
COUNTED, ABSENT, UNRELATED = "invoice.read", "invoice.search", "vendor.read"
STEPS = ("invoice.create", "invoice.edit", "invoice.submit", "invoice.approve")
ROUTE = "GET /v1/invoices/{id}"


@dataclass(frozen=True)
class Arrival:
    t: int
    name: str = COUNTED
    group: str = "u-t1-clerk"
    value: str | None = None
    key: int | None = None  # two arrivals with one key carry one uid
    log: str = "api"
    logged: int | None = None  # when the collector took it; default: not before any earlier one
    more: dict[str, Any] = field(default_factory=dict)


def events(arrivals: Iterable[Arrival], offset: int = 0) -> list[Event]:
    """Events in arrival order. `offset` shifts every time, in seconds."""
    out: list[Event] = []
    clock: int | None = None
    for n, a in enumerate(arrivals):
        own = a.t if a.logged is None else a.logged
        clock = own if clock is None else max(clock, own)
        taken = own if a.logged is not None else clock
        more = {"correlation_uid": a.group, "resource_uid": a.group, **a.more}
        if a.value is not None:
            more["client"] = a.value
        fields = make_event(
            a.name,
            log_name=a.log,
            sequence=n + 1,
            time=(a.t + offset) * S,
            actor_uid=a.group,
            actor_tenant_uid="t1",
            unmapped={"route": ROUTE},
            **more,
        )
        fields["uid"] = event_uid(a.log, 1 + (n if a.key is None else 100_000 + a.key))
        fields["logged_time"] = (taken + offset) * S
        out.append(Event(fields["uid"], a.log, fields["time"], fields["logged_time"], fields))
    return out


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


def hits(*times: int) -> list[Arrival]:
    return [Arrival(t) for t in times]


def values(*pairs: tuple[int, str | None]) -> list[Arrival]:
    return [Arrival(t, value=v) for t, v in pairs]


def marks(*pairs: tuple[int, str]) -> list[Arrival]:
    """`e` event, `a` absent side, `u` unrelated, `1` to `4` the steps of an ordered rule."""
    names = {"e": COUNTED, "a": ABSENT, "u": UNRELATED}
    names |= {str(i + 1): n for i, n in enumerate(STEPS)}
    return [Arrival(t, names[m]) for t, m in pairs]


COUNT = rule_text("event_count")
COUNT2 = rule_text("event_count", threshold=2)
DISTINCT = rule_text("value_count", 600, 2)
ORDERED = rule_text("temporal_ordered", 900)
BEFORE = rule_text("absent_before", 10)
AFTER = rule_text("absent_after", 60)
SINGLE = rule_text("single")


@dataclass(frozen=True)
class Case:
    """A row of SPEC 10.10: the final firing points, in seconds, and the final episodes."""

    id: str
    rule: str
    arrivals: list[Arrival]
    points: list[int]
    episodes: list[tuple[int, int]]
    lateness: int = 0
    gap: int = 60


ROUTED = rule_text("absent_before", 10, group_by=["correlation_uid"], report_by=["unmapped.route"])

DX = [
    Case("DX01", COUNT, hits(0, 10, 20, 30, 60), [60], [(60, 60)]),
    Case("DX02", COUNT, hits(0, 10, 20, 30, 61), [], []),
    Case("DX03", COUNT, hits(270, 280, 290, 310, 320), [320], [(320, 320)]),
    Case("DX04", COUNT, hits(10, 10, 10, 10, 10), [10], [(10, 10)]),
    Case("DX05", COUNT, hits(0, 10, 20, 60, 30), [60], [(60, 60)], 40),
    Case("DX06", COUNT, hits(0, 10, 20, 60, 30), [60], [(60, 60)], 5),
    Case(
        "DX07",
        COUNT,
        [Arrival(0), Arrival(10), Arrival(20, key=1), Arrival(20, key=1), Arrival(30)],
        [],
        [],
        60,
    ),
    Case("DX08", DISTINCT, values((0, "x"), (300, "x"), (600, "y")), [600], [(600, 600)], gap=600),
    Case("DX09", DISTINCT, values((0, "x"), (601, "y")), [], [], gap=600),
    Case("DX10", ORDERED, marks((100, "1"), (100, "2")), [100], [(100, 100)], gap=900),
    Case("DX11", ORDERED, marks((100, "2"), (101, "1")), [], [], gap=900),
    Case("DX12", ORDERED, marks((100, "2"), (95, "1")), [100], [(100, 100)], 60, gap=900),
    Case("DX13a", ORDERED, marks((0, "1"), (900, "2")), [900], [(900, 900)], gap=900),
    Case("DX13b", ORDERED, marks((0, "1"), (901, "2")), [], [], gap=900),
    Case(
        "DX14",
        COUNT2,
        hits(0, 10, 65, 70, 190, 200),
        [10, 65, 70, 200],
        [(10, 70), (200, 200)],
    ),
    Case(
        "DX15",
        COUNT2,
        hits(0, 10, 140, 150, 70, 80),
        [10, 70, 80, 140, 150],
        [(10, 150)],
        200,
    ),
    Case("DX16", BEFORE, marks((500, "a"), (500, "e")), [], [], gap=10),
    Case("DX17", BEFORE, marks((500, "e"), (498, "a"), (506, "u")), [], [], 5, gap=10),
    Case("DX18", BEFORE, marks((500, "e"), (505, "u"), (506, "u")), [500], [(500, 500)], 5, gap=10),
    Case("DX19a", BEFORE, marks((490, "a"), (500, "e")), [], [], gap=10),
    Case("DX19b", BEFORE, marks((489, "a"), (500, "e")), [500], [(500, 500)], gap=10),
    Case("DX20", AFTER, marks((0, "e"), (60, "a")), [], []),
    Case("DX21", AFTER, marks((0, "e"), (61, "a"), (65, "u"), (66, "u")), [0], [(0, 0)], 5),
    Case("DX24", COUNT, [Arrival(t, group="") for t in (0, 1, 2, 3, 4)], [], []),
    Case("DX26", COUNT, hits(0, 10, 20, 30, 40), [40], [(40, 40)]),
    Case(
        "DX27",
        ROUTED,
        [Arrival(0, group="c1"), Arrival(5, group="c2")],
        [0, 5],
        [(0, 5)],
        gap=10,
    ),
    Case("DX28", BEFORE, marks((500, "e"), (506, "u"), (495, "a")), [], [], 5, gap=10),
    Case("DX29", SINGLE, hits(0, 600, 1201), [0, 600, 1201], [(0, 600), (1201, 1201)], gap=600),
    Case(
        "DX30",
        BEFORE,
        marks((0, "e"), (8, "e"), (16, "e"), (17, "u"), (5, "a")),
        [0, 16],
        [(0, 0), (16, 16)],
        gap=10,
    ),
    Case(
        "DX31",
        DISTINCT,
        values((0, "x"), (100, "y"), (200, None)),
        [100, 200],
        [(100, 200)],
        gap=600,
    ),
    Case(
        "DX33",
        COUNT2,
        [Arrival(0), Arrival(10), Arrival(200, UNRELATED), Arrival(50)],
        [10, 50],
        [(10, 50)],
    ),
]

# ------------------------------------------------------------------------------------ SPEC 10.2

MX_EVENT: dict[str, Any] = {
    "activity_name": "invoice.read",
    "decision": "deny",
    "status_detail": "other_tenant",
    "status_code": "404",
    "actor_uid": "u-t1-clerk",
    "actor_roles": ["clerk"],
    "actor_tenant_uid": "t1",
    "resource_tenant_uid": "t2",
    "count": 0,
    "note": "a\\b*c",
    "unmapped": {"route": "/v1/invoices/{id}", "note": None},
}

ERROR = "load error"

# The selections as YAML, so that quoting and booleans are read as in a rule file.
MX: list[tuple[str, str, bool | str]] = [
    ("MX01", "activity_name: invoice.read", True),
    ("MX02", "activity_name: INVOICE.READ", True),
    ("MX03", "activity_name|cased: INVOICE.READ", False),
    ("MX04", "activity_name: invoice.*", True),
    ("MX05", "activity_name: invoice.rea?", True),
    ("MX06", r"activity_name: invoice\.*", False),
    ("MX07", "activity_name|contains: voice", True),
    ("MX08", "activity_name|startswith: [vendor., invoice.]", True),
    ("MX09", "activity_name|endswith: .write", False),
    ("MX10", "activity_name|contains|all: [invoice, read]", True),
    ("MX11", "activity_name|contains|all: [invoice, write]", False),
    ("MX12", "decision: [allow, deny]", True),
    ("MX13", "count: 0", True),
    ("MX14", 'count: "0"', True),
    ("MX15", "count|gte: 1", False),
    ("MX16", "count|lt: 1", True),
    ("MX17", "status_code|gte: 400", False),
    ("MX18", "actor_roles: clerk", True),
    ("MX19", "actor_roles|contains: admin", False),
    ("MX20", "nothing: null", True),
    ("MX21", "unmapped.note: null", True),
    ("MX22", "unmapped.note|exists: true", True),
    ("MX23", "nothing|exists: false", True),
    ("MX24", "resource_tenant_uid|fieldref: actor_tenant_uid", False),
    ("MX25", "resource_tenant_uid|fieldref|neq: actor_tenant_uid", True),
    ("MX26", "resource_tenant_uid|fieldref|neq: nothing", False),
    ("MX27", "[{decision: allow}, {status_detail: other_tenant}]", True),
    ("MX28", "{decision: deny, count|gte: 1}", False),
    ("MX29", "[invoice, read]", ERROR),
    ("MX30", "activity_name|re: inv.*", ERROR),
    ("MX31", r"note: a\b\*c", True),
    ("MX32", r"note: a\\b*", True),
    ("MX33", r"note: a\\*", True),
    ("MX34", r"note: a\*", False),
    ("MX35", "count: false", False),
    ("MX36", "activity_name|contains|all: invoice", ERROR),
]

# ------------------------------------------------------------------------------------ SPEC 10.3

CX_TRUTH = {
    "a": True,
    "b": False,
    "c": True,
    "sel_x": True,
    "sel_y": False,
    "filter_1": True,
    "_h": True,
}

CX: list[tuple[str, str, bool | str]] = [
    ("CX01", "a", True),
    ("CX02", "a and b", False),
    ("CX03", "a or b and c", True),
    ("CX04", "(a or b) and not c", False),
    ("CX05", "not a or c", True),
    ("CX06", "not (a and b)", True),
    ("CX07", "1 of sel_*", True),
    ("CX08", "all of sel_*", False),
    ("CX09", "1 of sel_* and not 1 of filter_*", False),
    ("CX10", "1 of them", True),
    ("CX11", "all of them", False),
    ("CX12", "not not a", True),
    ("CX13", "", ERROR),
    ("CX14", "a and", ERROR),
    ("CX15", "a b", ERROR),
    ("CX16", "(a", ERROR),
    ("CX17", "2 of sel_*", ERROR),
    ("CX18", "unknown", ERROR),
    ("CX19", "1 of nothing_*", ERROR),
    ("CX20a", "a | count() > 5", ERROR),
    ("CX20b", "a AND b", ERROR),
]
