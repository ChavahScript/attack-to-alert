"""C02: the application's role cannot reach another tenant's rows (CONTROLS 7)."""

from __future__ import annotations

import copy
import json
from collections.abc import Sequence
from typing import Any

from assurance.run import Check, Context, Outcome, verdict

# SPEC 5.3: the four roles of exceptions EX02 to EX05, and the bootstrap superuser.
BYPASS = {"payables_lookup", "payables_respond", "collector_ro", "harness_ro", "postgres"}
POLICY = "(tenant = current_setting('app.tenant'::text, true))"


def judge(subject: dict[str, Any]) -> Outcome:
    catalog, problems = subject["catalog"], []
    for table in catalog["tables"]:
        name, policies = table["name"], table["policies"]
        if not (table["enabled"] and table["forced"]):
            problems.append(f"{name}: row security is not enabled and forced")
        if [(p["using"], p["check"]) for p in policies] != [(POLICY, POLICY)]:
            problems.append(f"{name}: not exactly the one policy")
        if table["owner"] == "payables_app":
            problems.append(f"{name}: owned by payables_app")
    more = sorted(set(catalog["bypass"]) - BYPASS)
    problems += [f"{role} bypasses row security" for role in more]
    if catalog["owned"] or catalog["memberships"]:
        problems.append("payables_app owns something or is a member of a role")
    for name, seen in catalog["rows"].items():
        problems += [f"{name}: {seen[k]} rows {k}" for k in seen if seen[k] != 0]
    for pair in subject["connection"]:
        if pair["foreign"] or not pair["own"]:
            problems.append(f"{pair['second']} after {pair['first']}: saw {pair['foreign']}")
    if not subject["connection"]:
        problems.append("no two tenants were asked on one connection")
    names = [t["name"] for t in catalog["tables"]]
    return verdict(len(names), len(set(names) & set(catalog["rows"])), problems)


def observe_ci(ctx: Context) -> dict[str, Any]:
    from assurance.probes import catalog
    from assurance.probes.api import one_connection

    with ctx.app(pool_size=1) as app:
        return {"catalog": catalog.facts(app.dsn), "connection": one_connection(app)}


def observe_lab(ctx: Context) -> dict[str, Any]:
    probes = ctx.root / "assurance" / "probes"
    return {
        "catalog": json.loads(ctx.in_container("api", probes / "catalog.py")),
        "connection": json.loads(
            ctx.in_container("api", probes / "api.py", "one_connection", "[]")
        ),
    }


def clean() -> dict[str, Any]:
    """Facts as they must be, for the planted bad cases to differ from in one way."""
    table = {
        "name": "invoice", "enabled": True, "forced": True, "owner": "payables_owner",
        "policies": [{"using": POLICY, "check": POLICY}],
    }  # fmt: skip
    return {
        "catalog": {
            "tables": [table],
            "bypass": sorted(BYPASS),
            "owned": 0,
            "memberships": 0,
            "rows": {"invoice": {"without": 0, "foreign": 0, "after": 0}},
        },
        "connection": [{"first": "t1", "second": "t2", "foreign": [], "own": True}],
    }


def planted(_: Context) -> Sequence[tuple[str, Any, str]]:
    scratch, bypass, reused = (copy.deepcopy(clean()) for _ in range(3))
    scratch["catalog"]["tables"].append(
        {"name": "scratch", "enabled": False, "forced": False, "owner": "postgres", "policies": []}
    )
    bypass["catalog"]["bypass"].append("payables_app")
    reused["connection"][0]["foreign"] = ["t1"]
    return [
        ("a table with a tenant column and no policy", scratch, "fail"),
        ("the application's role bypasses row security", bypass, "fail"),
        ("a reused connection shows another tenant", reused, "fail"),
        ("clean facts", clean(), "pass"),
    ]


CHECKS = [
    Check("C02", "behaviour", "ci", observe_ci, judge, planted),
    Check("C02", "live", "lab", observe_lab, judge, planted),
]
