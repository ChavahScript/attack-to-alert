"""Rule files: YAML in, `Rule` out, or a `LoadError` that names the form (SPEC 10.1).

Nothing is ignored in silence: a key that is not listed, a step that no rule names and a key that
stands twice are errors. The one load that stands at the end prints what was refused and why.
"""

from __future__ import annotations

import re
import sys
from collections.abc import Collection, Hashable, Mapping
from dataclasses import dataclass
from datetime import date
from pathlib import Path
from typing import Any

import yaml

from engine.cond import Node, evaluate, parse
from engine.match import Item, LoadError, Selection, load_selection, matches
from engine.store import Event

SOURCES = ("api", "idp", "respond", "collector")
LEVELS = ("informational", "low", "medium", "high", "critical")
SINGLE_GAP = 600_000
DAY = 86_400_000

_UNITS = {"s": 1_000, "m": 60_000, "h": 3_600_000, "d": DAY}
_STEP_KEYS = {"title", "name", "logsource", "detection"}
_TEXT_KEYS = {"title", "id", "name", "status", "description", "author", "license", "level"}
_LIST_KEYS = {"references", "tags", "falsepositives"}
_KINDS = {"detection", "correlation", "x-absence", "x-silence"}
_KEYS = _TEXT_KEYS | _LIST_KEYS | _KINDS | {"date", "logsource"}
_REQUIRED = ("title", "name", "author", "license", "level")

# Fields of the envelope (SPEC 9.1) that hold one value which nobody can choose freely. A group by
# any other field, for example one made of a memo, a search text or a user agent, is refused.
# fmt: off
GROUP_FIELDS = frozenset((
    "log_name", "activity_name", "status", "status_code", "status_detail", "decision",
    "actor_uid", "actor_type", "actor_tenant_uid", "session_uid", "src_ip",
    "resource_type", "resource_uid", "resource_tenant_uid", "correlation_uid",
    "unmapped.route", "unmapped.token_audience", "unmapped.token_client",
))
# fmt: on


@dataclass(frozen=True)
class Step:
    """A single-event rule: what an event must look like."""

    name: str
    service: str | None
    selections: Mapping[str, Selection]
    condition: Node

    def matches(self, event: Event) -> bool:
        if self.service is not None and event.log_name != self.service:
            return False
        truth = {name: matches(s, event.fields) for name, s in self.selections.items()}
        return evaluate(self.condition, truth)


@dataclass(frozen=True)
class Rule:
    """Times are milliseconds. For absence, step 0 is the event and step 1 the absent side."""

    id: str
    name: str
    title: str
    kind: str  # single, event_count, value_count, temporal_ordered, absence_before|after, silence
    level: str
    author: str
    license: str
    sources: tuple[str, ...]
    timespan: int  # also the episode gap
    steps: tuple[Step, ...] = ()
    group_by: tuple[tuple[str, ...], ...] = ((),)  # for each step; empty for a single rule
    threshold: int = 1
    field: str = ""
    report_by: tuple[str, ...] = ()
    tags: tuple[str, ...] = ()

    @property
    def last_step(self) -> int:
        """The step whose events can be firing points."""
        return len(self.steps) - 1 if self.kind == "temporal_ordered" else 0

    @property
    def attack(self) -> list[str]:
        """Technique identifiers: `attack.t1550.001` is T1550.001."""
        found = (re.fullmatch(r"attack\.(t\d{4}(?:\.\d{3})?)", t) for t in self.tags)
        return [m.group(1).upper() for m in found if m]


class _Loader(yaml.SafeLoader):
    """The safe loader, which would take the last of two equal keys."""

    def construct_mapping(self, node: Any, deep: bool = False) -> dict[Hashable, Any]:
        keys = [self.construct_object(k, deep=True) for k, _ in node.value]
        if len(set(map(str, keys))) < len(keys):
            raise LoadError(f"a key stands twice: {keys}")
        return super().construct_mapping(node, deep)


def load_rules(folder: Path) -> tuple[list[Rule], list[str]]:
    """The rules of `R*.yml`, and one line for each that was refused."""
    rules, refused = [], []
    for path in sorted(folder.glob("R*.yml")):
        try:
            rules.append(load_file(path))
        except (LoadError, UnicodeDecodeError) as error:
            refused.append(f"{path.name}: {error}")
    names = [r.name for r in rules]
    refused += [f"name used twice: {n}" for n in sorted(set(names)) if names.count(n) > 1]
    return rules, refused


def load_file(path: Path) -> Rule:
    return load_text(path.read_text(encoding="utf-8"), path.stem)


def load_text(text: str, rule_id: str) -> Rule:
    try:
        documents = list(yaml.load_all(text, _Loader))
    except (yaml.YAMLError, RecursionError, TypeError) as error:
        raise LoadError(f"not YAML: {error}") from None
    except ValueError as error:  # also a LoadError; PyYAML makes dates out of text
        raise error if isinstance(error, LoadError) else LoadError(str(error)) from None
    for document in documents:
        _mapping(document, _KEYS, "a rule")
        if len(_KINDS & document.keys()) != 1:
            raise LoadError(f"a document has exactly one of {sorted(_KINDS)}")
    outer = [d for d in documents if "detection" not in d] or documents
    if len(outer) != 1:
        raise LoadError(f"one rule to a file, found {len(outer)}")
    return _rule(outer[0], [d for d in documents if d is not outer[0]], rule_id)


def _rule(outer: dict[str, Any], others: list[dict[str, Any]], rule_id: str) -> Rule:
    _header(outer)
    steps: dict[str, Step] = {}
    for document in others:
        extra = document.keys() - _STEP_KEYS
        if extra:
            raise LoadError(f"a step does not alert by itself and has no {sorted(extra)}")
        step = _step(document)
        if step.name in steps:
            raise LoadError(f"step defined twice: {step.name}")
        steps[step.name] = step
    common: dict[str, Any] = {
        **{k: outer[k] for k in _REQUIRED},
        "id": rule_id,
        "tags": tuple(outer.get("tags", ())),
    }
    if "detection" in outer:
        single = _step(outer)
        return Rule(
            kind="single",
            sources=_sources([single]),
            timespan=SINGLE_GAP,
            steps=(single,),
            **common,
        )
    if "logsource" in outer:
        raise LoadError("logsource belongs to the steps")
    if "x-silence" in outer:
        special = _silence(outer["x-silence"])
    elif "x-absence" in outer:
        special = _absence(outer["x-absence"], steps)
    else:
        special = _correlation(outer["correlation"], steps)
    unused = steps.keys() - {s.name for s in special.get("steps", ())}
    if unused:
        raise LoadError(f"no rule names the step {sorted(unused)}")
    if "steps" in special:
        special["sources"] = _sources(special["steps"])
    return Rule(**special, **common)


def _header(outer: dict[str, Any]) -> None:
    for key in _REQUIRED:
        if not outer.get(key):
            raise LoadError(f"{key} is missing")
    for key in _TEXT_KEYS & outer.keys():
        _text(outer[key], key)
    for key in _LIST_KEYS & outer.keys():
        _names(outer[key], key)
    if not isinstance(outer.get("date", ""), str | date):
        raise LoadError("date is not a date")
    if outer["level"] not in LEVELS:
        raise LoadError(f"level is none of {LEVELS}: {outer['level']}")


def _step(document: dict[str, Any]) -> Step:
    for key in ("name", "logsource", "detection"):
        if key not in document:
            raise LoadError(f"{key} is missing")
    source = _mapping(document["logsource"], {"product", "service"}, "logsource")
    if source.get("product") != "payables":
        raise LoadError(f"logsource.product is payables: {source}")
    service = source.get("service")
    if "service" in source and service not in SOURCES:
        raise LoadError(f"logsource.service is one of {SOURCES}: {service}")
    detection = document["detection"]
    if not isinstance(detection, dict) or "condition" not in detection:
        raise LoadError("a detection is a map with a condition")
    if not all(isinstance(k, str) for k in detection):
        raise LoadError("a selection name is a text")
    selections = {k: load_selection(v) for k, v in detection.items() if k != "condition"}
    condition = parse(detection["condition"], selections)
    _text(document.get("title", "-"), "title")
    return Step(_text(document["name"], "name"), service, selections, condition)


def _sources(steps: Collection[Step]) -> tuple[str, ...]:
    """What the rule reads. A step without a service reads all four."""
    read = {s.service for s in steps}
    return SOURCES if None in read else tuple(s for s in SOURCES if s in read)


def _correlation(value: object, steps: Mapping[str, Step]) -> dict[str, Any]:
    allowed = {"type", "rules", "condition", "timespan", "group-by", "aliases"}
    found = _mapping(value, allowed, "correlation")
    kind = found.get("type")
    if kind not in ("event_count", "value_count", "temporal_ordered"):
        raise LoadError(f"correlation.type not supported: {kind}")
    used = _named(_names(found.get("rules"), "correlation.rules"), steps)
    result: dict[str, Any] = {
        "kind": kind,
        "steps": used,
        "timespan": _timespan(found.get("timespan")),
        "group_by": _groups(found, used),
    }
    if kind == "temporal_ordered":
        if "condition" in found:
            raise LoadError("temporal_ordered needs every step and takes no condition")
        if not 2 <= len(used) <= 4:
            raise LoadError(f"temporal_ordered has 2 to 4 steps, not {len(used)}")
        _apart(used)
        return result
    keys = {"gte", "gt"} | ({"field"} if kind == "value_count" else set())
    condition = _mapping(found.get("condition"), keys, f"condition of {kind}")
    if len(condition.keys() & {"gte", "gt"}) != 1:
        raise LoadError("condition has exactly one of gte and gt")
    bound = condition.get("gte", condition.get("gt"))
    threshold = bound + ("gt" in condition) if type(bound) is int else 0
    if threshold < 1:
        raise LoadError(f"condition needs a positive integer: {condition}")
    if kind == "value_count":
        result["field"] = _text(condition.get("field"), "condition.field")
    return {**result, "threshold": threshold}


def _groups(found: Mapping[str, Any], used: Collection[Step]) -> tuple[tuple[str, ...], ...]:
    """The fields of group-by for each step, with the aliases put in."""
    names = _names(found.get("group-by"), "group-by")
    aliases = found.get("aliases", {})
    if not isinstance(aliases, dict) or ("aliases" in found and not aliases):
        raise LoadError("aliases is a map from alias to step to field")
    for alias, fields in aliases.items():
        if alias not in names:
            raise LoadError(f"alias is not in group-by: {alias}")
        if not isinstance(fields, dict) or fields.keys() != {s.name for s in used}:
            raise LoadError(f"alias {alias} names one field for each step")
        if not all(isinstance(field, str) and field for field in fields.values()):
            raise LoadError(f"alias {alias} names a field as a text: {fields}")
    return tuple(
        _group_fields([aliases[n][step.name] if n in aliases else n for n in names])
        for step in used
    )


def _group_fields(names: list[str]) -> tuple[str, ...]:
    if not 1 <= len(names) <= 3 or len(set(names)) < len(names):
        raise LoadError(f"1 to 3 different fields to group by: {names}")
    for name in names:
        if name not in GROUP_FIELDS:
            raise LoadError(f"not a field to group by (its text may be anybody's): {name}")
    return tuple(names)


def _absence(value: object, steps: Mapping[str, Step]) -> dict[str, Any]:
    allowed = {"mode", "event", "absent", "group-by", "timespan", "report-by"}
    found = _mapping(value, allowed, "x-absence")
    mode = found.get("mode")
    if mode not in ("before", "after"):
        raise LoadError(f"x-absence.mode is before or after: {mode}")
    sides = [_text(found.get(k), f"x-absence.{k}") for k in ("event", "absent")]
    group = _group_fields(_names(found.get("group-by"), "group-by"))
    result: dict[str, Any] = {
        "kind": f"absence_{mode}",
        "steps": _named(sides, steps),
        "timespan": _timespan(found.get("timespan")),
        "group_by": (group, group),
    }
    if "report-by" in found:
        result["report_by"] = _group_fields(_names(found["report-by"], "report-by"))
    return result


def _silence(value: object) -> dict[str, Any]:
    found = _mapping(value, {"sources", "limit"}, "x-silence")
    sources = _names(found.get("sources"), "x-silence.sources")
    if not sources or not set(sources) <= set(SOURCES) or len(set(sources)) < len(sources):
        raise LoadError(f"x-silence.sources are different ones of {SOURCES}: {sources}")
    limit = found.get("limit")
    if type(limit) is not int or limit < 1:
        raise LoadError(f"x-silence.limit is a number of seconds: {limit}")
    return {"kind": "silence", "sources": tuple(sources), "timespan": limit * 1_000}


def _apart(used: Collection[Step]) -> None:
    """One event cannot serve two steps: each step has its own literal activity names."""
    seen: set[str] = set()
    for step in used:
        names = _activities(step, step.condition)
        if not names:
            raise LoadError(f"an ordered step names literal activity_name values: {step.name}")
        if names & seen:
            raise LoadError(f"two steps share an activity_name: {sorted(names & seen)}")
        seen |= names


def _activities(step: Step, node: Node) -> set[str] | None:
    """The only activity names with which this part of a condition can be true; None: any."""
    if node.op == "not":
        return None
    if node.op == "name":
        found = [_literal_names(items) for items in step.selections[node.name].maps]
        known = [names for names in found if names]
        return set().union(*known) if len(known) == len(found) else None
    parts = [_activities(step, part) for part in node.parts]
    known = [p for p in parts if p is not None]
    if node.op == "and":
        return set.intersection(*known) if known else None
    return set().union(*known) if len(known) == len(parts) else None


def _literal_names(items: tuple[Item, ...]) -> set[str]:
    for item in items:
        plain = item.field == "activity_name" and item.modifiers <= {"cased"}
        texts = [v for v in item.values if isinstance(v, str) and not re.search(r"[*?\\]", v)]
        if plain and len(texts) == len(item.values):
            return {v.lower() for v in texts}
    return set()


def _named(names: list[str], steps: Mapping[str, Step]) -> tuple[Step, ...]:
    unknown = [n for n in names if n not in steps]
    if unknown or not names or len(set(names)) < len(names):
        raise LoadError(f"not different single rules of this file: {names}")
    return tuple(steps[n] for n in names)


def _timespan(value: object) -> int:
    found = re.fullmatch(r"(\d{1,9})([smhd])", value) if isinstance(value, str) else None
    span = int(found[1]) * _UNITS[found[2]] if found else 0
    if not 1 <= span <= DAY:
        raise LoadError(f"timespan is an integer with s, m, h or d, at most 24 h: {value}")
    return span


def _mapping(value: object, allowed: Collection[str], what: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise LoadError(f"{what} is not a map: {value!r}")
    unknown = sorted(str(k) for k in value if k not in allowed)
    if unknown:
        raise LoadError(f"not supported in {what}: {unknown}")
    return value


def _names(value: object, what: str) -> list[str]:
    if not isinstance(value, list) or not all(isinstance(v, str) and v for v in value):
        raise LoadError(f"{what} is a list of texts: {value!r}")
    return value


def _text(value: object, what: str) -> str:
    if not isinstance(value, str) or not value:
        raise LoadError(f"{what} is a text: {value!r}")
    return value


def main(argv: list[str]) -> int:
    rules, refused = load_rules(Path(argv[1] if len(argv) > 1 else "rules"))
    print(f"{len(rules)} rules loaded, {len(refused)} refused")
    for line in refused:
        print(f"refused: {line}")
    return 1 if refused else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
