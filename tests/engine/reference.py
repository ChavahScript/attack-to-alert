"""A second reading of SPEC 10.1 to 10.3: YAML to `engine.oracle.Rule`, in the plainest form.

Written from the specification alone, without sight of `engine/match.py`, `engine/cond.py` and
`engine/load.py`. The oracle needs predicates; taking them from the engine would let a fault in the
matcher hide in both. Nothing here is fast.
"""

from __future__ import annotations

import operator
import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from engine.oracle import Event, Rule

Fields = Mapping[str, Any]
Predicate = Callable[[Fields], bool]

TOP = {
    "title",
    "id",
    "name",
    "status",
    "description",
    "author",
    "license",
    "date",
    "references",
    "tags",
    "level",
    "falsepositives",
    "logsource",
    "detection",
    "correlation",
    "x-absence",
    "x-silence",
}
STEP_KEYS = {"title", "name", "logsource", "detection"}
LEVELS = {"informational", "low", "medium", "high", "critical"}
SERVICES = {"api", "idp", "respond", "collector"}
UNITS = {"s": 1_000, "m": 60_000, "h": 3_600_000, "d": 86_400_000}
COMPARE = {"gt": operator.gt, "gte": operator.ge, "lt": operator.lt, "lte": operator.le}
MODIFIERS = {"contains", "startswith", "endswith", "all", "cased", "exists", "fieldref", "neq"}
MODIFIERS |= COMPARE.keys()
FREE_TEXT = {"memo", "q", "search", "user_agent"}


class NotAccepted(ValueError):
    """The form is not accepted (SPEC 10.1)."""


def refuse(condition: object, why: str) -> None:
    if condition:
        raise NotAccepted(why)


# ---------------------------------------------------------------- values and patterns (SPEC 10.2)

MISSING = object()


def lookup(fields: Fields, name: str) -> Any:
    if name in fields:
        return fields[name]
    head, _, tail = name.partition(".")
    inner = fields.get(head)
    return inner.get(tail, MISSING) if tail and isinstance(inner, Mapping) else MISSING


def tokens(text: str) -> list[str]:
    """Plain characters, and the two wildcards as `*!` and `?!`."""
    out, i = [], 0
    while i < len(text):
        here = text[i]
        if here == "\\" and i + 1 < len(text) and text[i + 1] in "*?\\":
            out.append(text[i + 1])
            i += 2
            continue
        out.append(here + "!" if here in "*?" else here)
        i += 1
    return out


def pattern(text: str, cased: bool, before: bool, after: bool) -> re.Pattern[str]:
    wild = {"*!": ".*", "?!": "."}
    body = "".join(wild.get(t) or re.escape(t) for t in tokens(text))
    flags = re.DOTALL | (re.NOFLAG if cased else re.IGNORECASE)
    return re.compile((".*" if before else "") + body + (".*" if after else ""), flags)


def is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def one_value(value: Any, mods: Sequence[str]) -> Callable[[Any], bool]:
    """Does one scalar of the event match one value of the rule?"""
    cased = "cased" in mods
    part = {"contains", "startswith", "endswith"} & set(mods)
    if value is None:
        refuse(part, "null with a text modifier")
        return lambda got: got is None or got is MISSING
    if isinstance(value, bool):
        refuse(part, "boolean with a text modifier")
        return lambda got: isinstance(got, bool) and got is value
    order = [m for m in mods if m in COMPARE]
    if order:
        refuse(not is_int(value), f"{order[0]} without an integer")
        return lambda got: is_int(got) and COMPARE[order[0]](got, value)
    if is_int(value) and not part:
        return lambda got: got == value if is_int(got) else _text(got, str(value), cased)
    refuse(not isinstance(value, str | int), f"a value that is neither text nor integer: {value!r}")
    before = bool(part & {"contains", "endswith"})
    after = bool(part & {"contains", "startswith"})
    regex = pattern(str(value), cased, before, after)

    def test(got: Any) -> bool:
        return (isinstance(got, str) or is_int(got)) and regex.fullmatch(str(got)) is not None

    return test


def _text(got: Any, want: str, cased: bool) -> bool:
    if not isinstance(got, str):
        return False
    return got == want if cased else got.lower() == want.lower()


def field_item(key: Any, value: Any) -> Predicate:
    refuse(not isinstance(key, str), "a field name that is not text")
    name, *mods = key.split("|")
    refuse(not name, "no field name")
    for m in mods:
        refuse(m not in MODIFIERS, f"unsupported modifier {m}")
    refuse("neq" in mods and "fieldref" not in mods, "neq without fieldref")
    if "exists" in mods:
        refuse(mods != ["exists"] or not isinstance(value, bool), "exists takes true or false")
        return lambda fields: (lookup(fields, name) is not MISSING) is value
    if "fieldref" in mods:
        refuse(set(mods) - {"fieldref", "neq", "cased"}, "fieldref with another modifier")
        refuse(not isinstance(value, str), "fieldref needs one field name")
        return lambda fields: _fieldref(fields, name, value, "neq" in mods, "cased" in mods)
    refuse("all" in mods and not (isinstance(value, list) and len(value) > 1), "all with one value")
    refuse(isinstance(value, dict), "a map as a value")
    if isinstance(value, list):
        refuse(not value, "an empty list of values")
        refuse(any(isinstance(v, list | dict) for v in value), "a nested value")
    tests = [one_value(v, mods) for v in (value if isinstance(value, list) else [value])]
    join = all if "all" in mods else any

    def test(fields: Fields) -> bool:
        got = lookup(fields, name)
        elements = got if isinstance(got, list) else [got]
        return join(any(t(x) for x in elements) for t in tests)

    return test


def _fieldref(fields: Fields, left: str, right: str, negate: bool, cased: bool) -> bool:
    a, b = lookup(fields, left), lookup(fields, right)
    if a in (MISSING, None) or b in (MISSING, None):
        return False
    if isinstance(a, bool) or isinstance(b, bool):
        same = a is b
    elif is_int(a) and is_int(b):
        same = a == b
    else:
        same = _text(str(a), str(b), cased)
    return same is not negate


def selection(obj: Any) -> Predicate:
    if isinstance(obj, dict):
        refuse(not obj, "an empty map")
        items = [field_item(k, v) for k, v in obj.items()]
        return lambda fields: all(item(fields) for item in items)
    refuse(not isinstance(obj, list) or not obj, "neither a map nor a list")
    refuse(not all(isinstance(o, dict) for o in obj), "keyword search")
    maps = [selection(o) for o in obj]
    return lambda fields: any(m(fields) for m in maps)


# ------------------------------------------------------------------------- conditions (SPEC 10.3)

Truth = Mapping[str, bool]


def condition(text: Any, names: Sequence[str]) -> Callable[[Truth], bool]:
    refuse(not isinstance(text, str), "a condition that is not one text")
    words = re.findall(r"[()]|[^\s()]+", text)
    expr, rest = _or(words, names)
    refuse(rest, f"left over: {rest}")
    return expr


def _or(words: list[str], names: Sequence[str]) -> Any:
    left, words = _and(words, names)
    while words[:1] == ["or"]:
        right, words = _and(words[1:], names)
        left = (lambda a, b: lambda t: a(t) or b(t))(left, right)
    return left, words


def _and(words: list[str], names: Sequence[str]) -> Any:
    left, words = _not(words, names)
    while words[:1] == ["and"]:
        right, words = _not(words[1:], names)
        left = (lambda a, b: lambda t: a(t) and b(t))(left, right)
    return left, words


def _not(words: list[str], names: Sequence[str]) -> Any:
    refuse(not words, "the condition ends too early")
    head, rest = words[0], words[1:]
    if head == "not":
        inner, rest = _not(rest, names)
        return (lambda t: not inner(t)), rest
    if head == "(":
        inner, rest = _or(rest, names)
        refuse(rest[:1] != [")"], "no closing parenthesis")
        return inner, rest[1:]
    if rest[:1] == ["of"]:
        refuse(head not in ("1", "all"), f"{head} of")
        refuse(len(rest) < 2, "of nothing")
        chosen = _chosen(rest[1], names)
        join = any if head == "1" else all
        return (lambda t: join(t[n] for n in chosen)), rest[2:]
    refuse(head not in names, f"unknown name {head}")
    return (lambda t: t[head]), rest


def _chosen(word: str, names: Sequence[str]) -> list[str]:
    if word == "them":
        found = [n for n in names if not n.startswith("_")]
    else:
        refuse(not re.fullmatch(r"[\w*-]+", word), f"not a pattern: {word}")
        shape = re.compile(".*".join(re.escape(p) for p in word.split("*")))
        found = [n for n in names if shape.fullmatch(n)]
    refuse(not found, f"nothing is called {word}")
    return found


# ------------------------------------------------------------------------------ files (SPEC 10.1)


@dataclass(frozen=True)
class Step:
    name: str
    service: str | None
    test: Predicate
    activities: frozenset[str]

    def __call__(self, e: Event) -> bool:
        return self.service in (None, e.log_name) and self.test(e.fields)


@dataclass(frozen=True)
class Loaded:
    rule: Rule | None  # None for silence
    outer: dict[str, Any]
    steps: tuple[Step, ...]
    sources: tuple[str, ...]
    limit: int = 0


def step_of(doc: dict[str, Any]) -> Step:
    detection = doc.get("detection")
    refuse(not isinstance(detection, dict), "no detection")
    parts = {n: selection(v) for n, v in detection.items() if n != "condition"}
    refuse(not parts, "a detection without a selection")
    test = condition(detection.get("condition", ""), list(parts))
    source = doc.get("logsource")
    refuse(not isinstance(source, dict), "no logsource")
    refuse(source.keys() - {"product", "service"}, "logsource")
    refuse(source.get("product") != "payables", "logsource product")
    service = source.get("service")
    refuse(service is not None and service not in SERVICES, "logsource service")
    return Step(
        str(doc.get("name", "")),
        service,
        lambda fields: test({n: p(fields) for n, p in parts.items()}),
        activities(detection),
    )


def activities(detection: dict[str, Any]) -> frozenset[str]:
    found: set[str] = set()
    for part in detection.values():
        for name, value in part.items() if isinstance(part, dict) else ():
            if name.partition("|")[0] == "activity_name":
                values = value if isinstance(value, list) else [value]
                found |= {v.lower() for v in values if isinstance(v, str)}
    return frozenset(found)


def span(value: Any) -> int:
    match = re.fullmatch(r"(\d+)([smhd])", str(value))
    refuse(match is None, f"timespan {value}")
    assert match is not None
    length = int(match[1]) * UNITS[match[2]]
    refuse(not 0 < length <= UNITS["d"], "timespan above 24 h")
    return length


def load(path: Path) -> Loaded:
    return load_text(path.read_text(encoding="utf-8"), path.stem)


def load_text(text: str, rule_id: str) -> Loaded:
    docs = list(yaml.safe_load_all(text))
    for doc in docs:
        refuse(not isinstance(doc, dict), "a document that is not a map")
        refuse(doc.keys() - TOP, f"unknown keys {sorted(doc.keys() - TOP)}")
    *inner, outer = docs
    refuse(outer.get("level") not in LEVELS, "level")
    steps = {}
    for doc in inner:
        refuse(doc.keys() - STEP_KEYS, f"a step with {sorted(doc.keys() - STEP_KEYS)}")
        steps[doc["name"]] = step_of(doc)
    kinds = [k for k in ("detection", "correlation", "x-absence", "x-silence") if k in outer]
    refuse(len(kinds) != 1, f"one kind of rule, not {kinds}")
    if kinds == ["detection"]:
        refuse(inner, "a step that nothing names")
        step = step_of(outer)
        services = (step.service,) if step.service else tuple(sorted(SERVICES))
        return Loaded(Rule(rule_id, "single", (step,)), outer, (step,), services)
    if kinds == ["x-silence"]:
        part = outer["x-silence"]
        refuse(part.keys() != {"sources", "limit"}, "x-silence")
        return Loaded(None, outer, (), tuple(part["sources"]), part["limit"] * 1_000)
    if kinds == ["correlation"]:
        return correlation(rule_id, outer, steps)
    return absence(rule_id, outer, steps)


def named(steps: dict[str, Step], names: list[str]) -> tuple[Step, ...]:
    for n in names:
        refuse(n not in steps, f"no step {n}")
    refuse(set(names) != steps.keys(), "a step that nothing names")
    return tuple(steps[n] for n in names)


def services_of(steps: tuple[Step, ...]) -> tuple[str, ...]:
    out: set[str] = set()
    for s in steps:
        out |= {s.service} if s.service else SERVICES
    return tuple(sorted(out))


def grouping(part: dict[str, Any]) -> list[str]:
    names = part.get("group-by")
    refuse(not isinstance(names, list) or not 1 <= len(names) <= 3, "group-by")
    refuse(FREE_TEXT & set(names), "a group-by field that an attacker writes")
    return list(names)


def correlation(rule_id: str, outer: dict[str, Any], steps: dict[str, Step]) -> Loaded:
    part = outer["correlation"]
    kind = part.get("type")
    refuse(kind not in ("event_count", "value_count", "temporal_ordered"), f"type {kind}")
    chosen = named(steps, part["rules"])
    names, aliases = grouping(part), part.get("aliases", {})
    group_by = tuple(tuple(aliases.get(n, {}).get(s.name, n) for n in names) for s in chosen)
    threshold, value_field = 1, ""
    if kind == "temporal_ordered":
        refuse("condition" in part, "a condition on an ordered rule")
        refuse(not 2 <= len(chosen) <= 4, "2 to 4 steps")
        for i, s in enumerate(chosen):
            refuse(not s.activities, "a step without activity_name")
            refuse(any("*" in a or "?" in a for a in s.activities), "a wildcard activity_name")
            for other in chosen[:i]:
                refuse(s.activities & other.activities, "two steps share an activity_name")
    else:
        rest = dict(part.get("condition", {}))
        value_field = rest.pop("field", "")
        refuse(bool(value_field) is not (kind == "value_count"), "field")
        refuse(len(rest) != 1 or rest.keys() - {"gt", "gte"}, "condition")
        ((word, number),) = rest.items()
        refuse(not is_int(number), "condition")
        threshold = number + (word == "gt")
    length = span(part["timespan"])
    rule = Rule(rule_id, kind, chosen, group_by, length, threshold, value_field)
    return Loaded(rule, outer, chosen, services_of(chosen))


def absence(rule_id: str, outer: dict[str, Any], steps: dict[str, Step]) -> Loaded:
    part = outer["x-absence"]
    refuse(part.keys() - {"mode", "event", "absent", "group-by", "timespan", "report-by"}, "key")
    refuse(part.get("mode") not in ("before", "after"), "mode")
    chosen = named(steps, [part["event"], part["absent"]])
    names = tuple(grouping(part))
    rule = Rule(
        rule_id,
        "absent_" + part["mode"],
        chosen,
        (names, names),
        span(part["timespan"]),
        report_by=tuple(part.get("report-by", ())),
    )
    return Loaded(rule, outer, chosen, services_of(chosen))
