"""C07: each rule fires on its attack and not on its look-alike; silence is seen (CONTROLS 7).

Two rules have an attack that can be carried out on the fixed build (R01, R08); they meet events of
today. The other attacks need a weakness: their events come from the fixtures, and each of them must
still be an event that today's build could write.
"""

from __future__ import annotations

import json
import subprocess
import time
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from assurance import inventory
from assurance.run import Check, Context, Outcome, verdict

PAUSE = 65
HEARD = 60_000
KINDS = ("tp", "tn")


def opened(rule_text: str, rule_id: str, lines: Sequence[dict[str, Any]]) -> bool:
    """Whether the rule opens an alert on these events and ticks, in the order of arrival."""
    from engine.load import load_text
    from engine.run import Engine
    from engine.store import Event

    engine = Engine([load_text(rule_text, rule_id)])
    changes = []
    for line in lines:
        if "tick" in line:
            changes += engine.tick(int(line["tick"]))
        else:
            times = int(line["time"]), int(line["logged_time"])
            changes += engine.push(Event(line["uid"], line["log_name"], *times, line))
    changes += engine.finish()
    return any(c.kind == "OPEN" and c.rule_id == rule_id for c in changes)


def judge(subject: dict[str, Any]) -> Outcome:
    from payables.events import problems as envelope

    problems, tested = [], set()
    for rule_id, case in sorted(subject["rules"].items()):
        for kind in KINDS:
            events = [e for e in case[kind] if "tick" not in e]
            broken = [p for e in events for p in envelope(e)]
            if broken or not events:
                problems.append(f"{rule_id}.{kind}: {broken[:1] or 'no events'}")
                continue
            if opened(case["text"], rule_id, case[kind]) != (kind == "tp"):
                said = "fires on its look-alike" if kind == "tn" else "does not fire on its attack"
                problems.append(f"{rule_id} {said}")
        tested.add(rule_id)
    for source, fact in sorted(subject["sources"].items()):
        tested.add(source)
        if not fact["heard"]:
            problems.append(f"{source}: not heard from")
        elif not fact["alerted"]:
            problems.append(f"{source}: paused for {PAUSE} s and no alert")
    population = set(subject["population"])
    return verdict(len(population), len(tested & population), problems)


def fixtures(root: Path) -> dict[str, dict[str, Any]]:
    out = {}
    for path in sorted((root / "rules").glob("R*.yml")):
        case: dict[str, Any] = {"text": path.read_text(encoding="utf-8")}
        for kind in KINDS:
            file = root / "rules" / "fixtures" / f"{path.stem}.{kind}.jsonl"
            case[kind] = [json.loads(x) for x in file.read_text(encoding="utf-8").splitlines()]
        out[path.stem] = case
    return out


def shipped(events: Sequence[dict[str, Any]]) -> list[dict[str, Any]]:
    """Stored events with what the collector adds."""
    from payables.events import event_uid

    return [
        {**e, "uid": event_uid(e["log_name"], e["sequence"]), "logged_time": e["time"] + 900}
        for e in sorted(events, key=lambda e: int(e["sequence"]))
    ]


def _subject(ctx: Context, today: dict[str, Any], sources: dict[str, Any]) -> dict[str, Any]:
    rules = fixtures(ctx.root)
    for name, events in today.items():
        rule_id, _, kind = name.partition(".")
        rules[rule_id][kind] = shipped(events)
    population = inventory.rules_and_sources(ctx.root)
    return {"rules": rules, "sources": sources, "population": population}


def observe_ci(ctx: Context) -> dict[str, Any]:
    from assurance.probes.api import rule_events

    with ctx.app() as app:
        return _subject(ctx, rule_events(app), {})


def observe_lab(ctx: Context) -> dict[str, Any]:
    probe = ctx.root / "assurance" / "probes" / "api.py"
    today = json.loads(ctx.in_container("api", probe, "rule_events", "[]"))
    from payables.events import SOURCES

    heard = {source: _heard(ctx.root, source) for source in SOURCES}
    sources = {s: {"heard": heard[s], "alerted": False} for s in SOURCES}
    if all(heard.values()):
        for source in SOURCES:
            sources[source]["alerted"] = _paused(ctx.root, source)
    return _subject(ctx, today, sources)


def _heard(root: Path, source: str) -> bool:
    """Whether the newest event of a source reached its telemetry file less than 60 s ago."""
    path = root / "lab" / "run" / "telemetry" / f"{source}.jsonl"
    lines = path.read_text(encoding="utf-8").splitlines() if path.exists() else []
    return bool(lines) and time.time() * 1000 - json.loads(lines[-1])["logged_time"] < HEARD


def _paused(root: Path, source: str) -> bool:
    """Pause the container of a source for 65 s and look for an alert of R10 that names it."""
    alerts = root / "lab" / "run" / "alerts" / "alerts.jsonl"
    seen = len(alerts.read_text(encoding="utf-8").splitlines()) if alerts.exists() else 0
    compose = ["docker", "compose", "-f", "lab/compose.yaml", "-p", "a2a", "--profile", "lab"]
    subprocess.run([*compose, "pause", source], cwd=root, check=True, capture_output=True)
    try:
        time.sleep(PAUSE)
    finally:
        subprocess.run([*compose, "unpause", source], cwd=root, check=True, capture_output=True)
    time.sleep(15)  # a heartbeat, so that the next source is judged on its own
    fresh = [json.loads(x) for x in alerts.read_text(encoding="utf-8").splitlines()[seen:]]
    return any(
        a["rule_id"] == "R10" and a["change"] == "OPEN" and source in a["group"] for a in fresh
    )


def planted(ctx: Context) -> Sequence[tuple[str, Any, str]]:
    impossible, loud, silent = (_subject(ctx, {}, {}) for _ in range(3))
    name = "condition: refused and not missing_id"
    text = impossible["rules"]["R01"]["text"]
    impossible["rules"]["R01"]["text"] = text.replace(name, "condition: refused and not refused")
    loud["rules"]["R01"]["tn"] = loud["rules"]["R01"]["tp"]
    silent["sources"] = {"api": {"heard": True, "alerted": False}}
    return [
        ("a rule file with an impossible condition", impossible, "fail"),
        ("a look-alike that is an attack", loud, "fail"),
        ("a silent source without an alert", silent, "fail"),
    ]


CHECKS = [
    Check("C07", "behaviour", "ci", observe_ci, judge, planted),
    Check("C07", "live", "lab", observe_lab, judge, planted),
]
