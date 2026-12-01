"""Does one event match one selection (SPEC 10.2). Pure: no file, no clock, no state.

A selection is turned into tests when it is loaded, so that what the format does not allow is an
error then, and nothing is left to decide while events arrive.
"""

from __future__ import annotations

import operator
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

MISSING = object()
_ORDER = {"gt": operator.gt, "gte": operator.ge, "lt": operator.lt, "lte": operator.le}
_KINDS = {"contains", "startswith", "endswith", "exists", "fieldref", *_ORDER}
_PIECE = re.compile(r"\\([*?\\])|([*?])|(.)", re.DOTALL)  # escaped, wildcard, plain

Test = Callable[[Any, Mapping[str, object]], bool]  # the value found, and the whole event


class LoadError(ValueError):
    """A rule that the engine does not understand. It is refused as a whole, never in part."""


@dataclass(frozen=True)
class Item:
    field: str
    modifiers: frozenset[str]
    values: tuple[Any, ...]  # as the rule writes them
    tests: tuple[Test, ...]  # one for each value

    def holds(self, fields: Mapping[str, object]) -> bool:
        found = lookup(fields, self.field)
        quantifier = all if "all" in self.modifiers else any
        return quantifier(test(found, fields) for test in self.tests)


@dataclass(frozen=True)
class Selection:
    maps: tuple[tuple[Item, ...], ...]  # any of the maps, all items of it


def load_selection(obj: object) -> Selection:
    maps: list[Any] = obj if isinstance(obj, list) else [obj]
    if not maps or not all(isinstance(m, dict) and m for m in maps):
        raise LoadError(f"a selection is a map or a list of maps, none of them empty: {obj!r}")
    return Selection(tuple(tuple(_item(k, v) for k, v in m.items()) for m in maps))


def matches(selection: Selection, fields: Mapping[str, object]) -> bool:
    return any(all(item.holds(fields) for item in items) for items in selection.maps)


def lookup(fields: Mapping[str, object], name: str) -> object:
    """A field, or `outer.inner` one level down. MISSING is not the same as null."""
    if name in fields:
        return fields[name]
    outer, _, inner = name.partition(".")
    below = fields.get(outer)
    return below.get(inner, MISSING) if isinstance(below, Mapping) else MISSING


def _item(key: object, value: object) -> Item:
    field, *listed = key.split("|") if isinstance(key, str) else [""]
    modifiers, kinds = frozenset(listed), _KINDS.intersection(listed)
    values = value if isinstance(value, list) else [value]
    kind = next(iter(kinds), "")
    if not field or field.count(".") > 1:
        raise LoadError(f"a field is a name, at most one level down: {key!r}")
    if (
        modifiers - _KINDS - {"all", "cased", "neq"}
        or len(kinds) > 1
        or len(listed) > len(modifiers)
    ):
        raise LoadError(f"modifiers not supported: {key}")
    if ("neq" in modifiers and kind != "fieldref") or (
        "cased" in modifiers and kind in {"exists", *_ORDER}
    ):
        raise LoadError(f"modifiers that do not go together: {key}")
    if len(values) < (2 if "all" in modifiers else 1) or (kind == "exists" and len(values) > 1):
        raise LoadError(f"too few or too many values: {key}")
    tests = tuple(_test(str(key), kind, modifiers, v) for v in values)
    return Item(field, modifiers, tuple(values), tests)


def _test(key: str, kind: str, modifiers: frozenset[str], value: Any) -> Test:
    flags = re.DOTALL if "cased" in modifiers else re.DOTALL | re.IGNORECASE
    if kind == "exists" and type(value) is bool:
        return lambda found, _: (found is not MISSING) == value
    if kind in _ORDER and type(value) is int:
        return lambda found, _: any(type(x) is int and _ORDER[kind](x, value) for x in _each(found))
    if kind == "fieldref" and type(value) is str:
        neq = "neq" in modifiers
        return lambda found, fields: _refers(found, lookup(fields, value), flags, neq)
    if kind not in {"exists", "fieldref", *_ORDER} and type(value) in (str, int):
        whole = re.compile(_pattern(value, kind), flags)
        return lambda found, _: any(_text(x) and whole.fullmatch(str(x)) for x in _each(found))
    if kind == "" and value is None:
        return lambda found, _: found is MISSING or found is None
    if kind == "" and type(value) is bool:
        return lambda found, _: any(x is value for x in _each(found))
    raise LoadError(f"value not supported: {key}: {value!r}")


def _each(found: object) -> list[Any]:
    return found if isinstance(found, list) else [found]


def _text(x: object) -> bool:
    return type(x) in (str, int)  # an integer is compared by its text; a boolean is neither


def _refers(found: object, other: object, flags: int, neq: bool) -> bool:
    if any(x is MISSING or x is None for x in (found, other)):
        return False
    pairs = ((x, y) for x in _each(found) for y in _each(other))
    return neq != any(
        bool(re.fullmatch(re.escape(str(x)), str(y), flags)) if _text(x) and _text(y) else x is y
        for x, y in pairs
    )


def _pattern(value: str | int, kind: str) -> str:
    """The stars cut the text into parts. A middle part is taken at its first place and kept
    (atomic), so that text chosen by an attacker costs one pass per part."""
    parts = [""]
    for escaped, wild, plain in _PIECE.findall(value) if isinstance(value, str) else ():
        if wild == "*":
            parts.append("")
        else:
            parts[-1] += "." if wild else re.escape(escaped or plain)
    parts = parts if isinstance(value, str) else [str(value)]
    parts = ([""] if kind in ("contains", "endswith") else []) + parts
    parts += [""] if kind in ("contains", "startswith") else []
    middle = "".join(f"(?>.*?{part})" for part in parts[1:-1])
    return parts[0] if len(parts) == 1 else f"{parts[0]}{middle}.*{parts[-1]}"
