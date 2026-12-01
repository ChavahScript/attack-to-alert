# Reads roe/scope.yaml into a Scope (SPEC 3.5). It checks the form of the file only: whether the
# scope may be used is the guard's answer. A missing file is None, which the guard refuses.
from collections.abc import Hashable
from dataclasses import fields
from datetime import date
from pathlib import Path
from typing import Any

import yaml

from roe.guard import Scope

SCOPE_FILE = Path("roe/scope.yaml")
KEYS = frozenset(field.name for field in fields(Scope))
SETS = {"hosts": str, "ports": int, "actions": str, "banned": str}
NUMBERS = ("max_requests", "max_per_second")


class ScopeError(ValueError):
    """The scope file does not have the form of roe/scope.example.yaml."""


class _Loader(yaml.SafeLoader):
    # The plain loader keeps the last of two equal keys: a second "banned" would win silently.
    def construct_mapping(self, node: yaml.MappingNode, deep: bool = False) -> dict[Hashable, Any]:
        names = [self.construct_object(key, deep=True) for key, _ in node.value]
        if any(names.count(name) > 1 for name in names):
            raise ScopeError("a key is written twice")
        return super().construct_mapping(node, deep)


def load_scope(path: Path = SCOPE_FILE) -> Scope | None:
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return None
    except (OSError, UnicodeError) as error:
        raise ScopeError(f"{path}: cannot be read ({type(error).__name__})") from None
    try:
        return parse_scope(text)
    except ScopeError as error:
        raise ScopeError(f"{path}: {error}; the form is roe/scope.example.yaml") from None


def parse_scope(text: str) -> Scope:
    try:
        data = yaml.load(text, Loader=_Loader)  # noqa: S506  (a SafeLoader)
    except ScopeError:
        raise
    except (yaml.YAMLError, ValueError, TypeError, RecursionError) as error:
        raise ScopeError(f"not readable as YAML ({type(error).__name__})") from None
    if type(data) is not dict:
        raise ScopeError("not a list of keys and values")
    if unknown := sorted(str(key) for key in data if key not in KEYS):
        raise ScopeError(f"unknown key: {', '.join(unknown)}")
    if missing := sorted(KEYS - data.keys()):
        raise ScopeError(f"missing key: {', '.join(missing)}")
    # An unquoted date is a date in YAML.
    if type(data["signed_on"]) is date:
        data["signed_on"] = data["signed_on"].isoformat()
    for key in ("owner", "signed_on", "subnet"):
        if type(data[key]) is not str:
            raise ScopeError(f"{key} must be a text")
    for key in NUMBERS:
        if type(data[key]) is not int:
            raise ScopeError(f"{key} must be a whole number")
    for key, kind in SETS.items():
        data[key] = frozenset(_items(key, data[key], kind))
    window = _items("window", data["window"], int)
    if len(window) != 2:
        raise ScopeError("window must be [start, end]")
    data["window"] = (window[0], window[1])
    return Scope(**data)


def _items(key: str, value: object, kind: type) -> list[Any]:
    if type(value) is not list or any(type(item) is not kind for item in value):
        raise ScopeError(f"{key} must be a list, each item a {kind.__name__}")
    return value
