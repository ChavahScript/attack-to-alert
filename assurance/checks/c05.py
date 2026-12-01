"""C05: one event per decision with every key, and no credential in any log (CONTROLS 7)."""

from __future__ import annotations

import copy
import json
import time
from collections.abc import Sequence
from typing import Any

from assurance import inventory
from assurance.run import Check, Context, Outcome, verdict

# SPEC 9.1. `uid` and `logged_time` are added by the collector: 22 are stored, 24 are shipped.
TEXT = (
    "log_name", "activity_name", "status", "status_code", "status_detail", "actor_uid",
    "actor_type", "actor_tenant_uid", "session_uid", "src_ip", "client", "resource_type",
    "resource_uid", "resource_tenant_uid", "correlation_uid",
)  # fmt: skip
NUMBER = ("sequence", "time", "class_uid", "count")
OTHER = ("decision", "actor_roles", "unmapped")
STORED = {*TEXT, *NUMBER, *OTHER}
SHIPPED = STORED | {"uid", "logged_time"}


def _decision_problems(fact: dict[str, Any], keys: set[str], actions: set[str]) -> list[str]:
    name = f"{fact['route']} {fact['want']}"
    made = [e for e in fact["events"] if e.get("activity_name") in actions]
    requests = [e for e in fact["events"] if e.get("activity_name") == "http.request"]
    problems = []
    if (fact["status"] == 200) != (fact["want"] == "allow"):
        problems.append(f"{name}: answered {fact['status']}")
    if len(made) != 1 or len(requests) != 1:
        return [*problems, f"{name}: {len(made)} decisions, {len(requests)} requests"]
    event = made[0]
    if (event.get("activity_name"), event.get("decision")) != (fact["action"], fact["want"]):
        problems.append(f"{name}: says {event.get('activity_name')} {event.get('decision')}")
    if set(event) != keys:
        problems.append(f"{name}: keys differ {sorted(set(event) ^ keys)}")
    problems += [f"{name}: {k} is not text" for k in TEXT if not isinstance(event.get(k), str)]
    problems += [f"{name}: {k} is no integer" for k in NUMBER if type(event.get(k)) is not int]
    if not problems and event["time"] > requests[0]["time"]:
        problems.append(f"{name}: the decision is later than the request")
    return problems


def judge(subject: dict[str, Any]) -> Outcome:
    actions = {r["action"] for r in subject["routes"]}
    keys = SHIPPED if subject["shipped"] else STORED
    problems = []
    for fact in subject["decisions"]:
        problems += _decision_problems(fact, keys, actions)
    if len(subject["secrets"]) < 10:
        problems.append(f"{len(subject['secrets'])} secrets were planted, wanted 10")
    for place, text in subject["texts"].items():
        found = sorted(k for k, secret in subject["secrets"].items() if secret in text)
        problems += [f"{place} holds the planted secret {k}" for k in found]
    if not any(subject["texts"].values()):
        problems.append("no text was searched")
    asked = {f"{f['route']} {f['want']}" for f in subject["decisions"]}
    population = subject["population"]
    return verdict(len(population), len(asked & set(population)), problems)


def _subject(ctx: Context, decisions: Any, planted: Any, shipped: bool) -> dict[str, Any]:
    return {
        "routes": inventory.cases(ctx.root, "routes"),
        "population": inventory.INVENTORIES["decisions"](ctx.root),
        "decisions": decisions,
        "shipped": shipped,
        "secrets": planted["secrets"],
        "texts": {"api.log": planted["log"], "events": "\n".join(planted["events"])},
    }


def observe_ci(ctx: Context) -> dict[str, Any]:
    from assurance.probes import api

    with ctx.app() as app:
        made = api.decisions(app, inventory.cases(ctx.root, "routes"))
        return _subject(ctx, made, api.planted_secrets(app), shipped=False)


def observe_lab(ctx: Context) -> dict[str, Any]:
    """Ask in the `api` container; then search what reached the files of the lab on the host."""
    probe = ctx.root / "assurance" / "probes" / "api.py"
    routes = json.dumps(inventory.cases(ctx.root, "routes"))
    decisions = json.loads(ctx.in_container("api", probe, "decisions", routes))
    planted = json.loads(ctx.in_container("api", probe, "secrets", "[]"))
    time.sleep(5)  # the collector reads once a second
    run = ctx.root / "lab" / "run"
    shipped: dict[str, list[dict[str, Any]]] = {}
    for line in (run / "telemetry" / "api.jsonl").read_text(encoding="utf-8").splitlines():
        event = json.loads(line)
        shipped.setdefault(event["correlation_uid"], []).append(event)
    for fact in decisions:
        fact["events"] = shipped.get(fact["request"], [])
    subject = _subject(ctx, decisions, planted, shipped=True)
    for folder in ("telemetry", "spool", "alerts", "log"):
        for path in sorted((run / folder).rglob("*")):
            if path.is_file():
                name = path.relative_to(run).as_posix()
                subject["texts"][name] = path.read_text(encoding="utf-8", errors="replace")
    return subject


def clean(ctx: Context) -> dict[str, Any]:
    """Facts as they must be."""
    made: list[dict[str, Any]] = []
    for number, route in enumerate(inventory.cases(ctx.root, "routes")):
        for want in ("allow", "deny"):
            event: dict[str, Any] = {**dict.fromkeys(TEXT, ""), **dict.fromkeys(NUMBER, number)}
            event |= {"decision": want, "actor_roles": [], "unmapped": {}}
            event["activity_name"] = route["action"]
            request = {**event, "activity_name": "http.request", "decision": None}
            made.append(
                {
                    "route": route["route"],
                    "action": route["action"],
                    "want": want,
                    "status": 200 if want == "allow" else 404,
                    "request": str(number),
                    "events": [event, request],
                }
            )
    secrets = {f"s{n}": f"secret-{n:02d}-secret" for n in range(10)}
    planted = {"secrets": secrets, "log": "answered request=1", "events": ["{}"]}
    return _subject(ctx, made, planted, shipped=False)


def planted(ctx: Context) -> Sequence[tuple[str, Any, str]]:
    log, left_out, twice = (copy.deepcopy(clean(ctx)) for _ in range(3))
    log["texts"]["api.log"] += " authorization=secret-03-secret"
    left_out["decisions"][5]["events"].pop(0)
    twice["decisions"][6]["events"].append(twice["decisions"][6]["events"][0])
    return [
        ("a log line that holds one planted secret", log, "fail"),
        ("one decision event left out", left_out, "fail"),
        ("one decision written twice", twice, "fail"),
        ("clean facts", clean(ctx), "pass"),
    ]


CHECKS = [
    Check("C05", "behaviour", "ci", observe_ci, judge, planted),
    Check("C05", "behaviour", "lab", observe_lab, judge, planted),
]
