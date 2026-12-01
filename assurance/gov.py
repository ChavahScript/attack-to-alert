"""Reading gov/: controls, risks, exceptions, policies. Bad input is an error, never a default."""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import date, timedelta
from pathlib import Path
from typing import Any

import yaml

from assurance.status import ENVS, KINDS, Control
from assurance.trace import Statement

ROOT = Path(__file__).resolve().parents[1]
EXCEPTION_DAYS = 90
ACCEPTANCE_DAYS = {"HIGH": 30}  # otherwise EXCEPTION_DAYS
MAPS = ("csf", "sp800_53", "asvs", "owasp", "cwe")
VAGUE = re.compile(r"\b(appropriate(ly)?|timely|where possible|regularly)\b", re.IGNORECASE)
_UNENFORCED = re.compile(r"UNENFORCED: (\S.*)")


class Invalid(ValueError):
    """A file of gov/ that cannot be used. Exit code 65."""


@dataclass(frozen=True)
class ControlFile:
    """One entry of controls.yaml: what the status function needs, and the rest."""

    rule: Control
    env: str
    objective: str
    inventory: str
    paths: tuple[str, ...]
    tests: tuple[str, ...]
    command: str
    maps: dict[str, tuple[Any, ...]]
    risks: tuple[str, ...]

    @property
    def id(self) -> str:
        return self.rule.id


@dataclass(frozen=True)
class Risk:
    id: str
    statement: str
    position: int
    position_reason: str
    controls: tuple[str, ...]
    blast_from: tuple[str, ...]
    blast_note: str
    treatment: str
    acceptance: dict[str, Any] | None
    owner_role: str


@dataclass(frozen=True)
class Exempt:
    """One entry of exceptions.yaml."""

    id: str
    subject: str
    reason: str
    compensating: str
    approver_role: str
    opened: date
    expires: date
    approved: date | None
    closed: date | None


def read(root: Path, name: str) -> Any:
    path = root / "gov" / name
    try:
        return yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as error:
        raise Invalid(f"{path}: {error}") from None


def _entries(root: Path, name: str, key: str) -> list[dict[str, Any]]:
    entries = read(root, name).get(key)
    if not isinstance(entries, list) or not entries:
        raise Invalid(f"{name}: no {key}")
    ids = [e.get("id") for e in entries]
    if len(set(ids)) != len(ids) or not all(isinstance(i, str) for i in ids):
        raise Invalid(f"{name}: an id is missing or there twice")
    return entries


def _exact(name: str, entry: dict[str, Any], fields: set[str], more: frozenset[str]) -> None:
    missing, unknown = fields - entry.keys(), entry.keys() - fields - more
    if missing or unknown:
        raise Invalid(
            f"{name} {entry.get('id')}: missing {sorted(missing)}, unknown {sorted(unknown)}"
        )


def controls(root: Path = ROOT) -> dict[str, ControlFile]:
    if read(root, "controls.yaml").get("relation") != "supports":
        raise Invalid("controls.yaml: the only relation is `supports`")
    fields = {
        "id", "objective", "need", "env", "max_age", "min_tested", "population", "inventory",
        "test", "tests", "paths", "maps", "risks",
    }  # fmt: skip
    out = {}
    for e in _entries(root, "controls.yaml", "controls"):
        _exact("controls.yaml", e, fields, frozenset())
        numbers = [e["max_age"], e["min_tested"]]
        if e["need"] not in KINDS or e["env"] not in ENVS or e["max_age"] <= 0:
            raise Invalid(f"controls.yaml {e['id']}: need, env or max_age")
        if not all(type(n) is int and n >= 0 for n in numbers):
            raise Invalid(f"controls.yaml {e['id']}: a number is not one")
        if set(e["maps"]) != set(MAPS) or not e["tests"] or not e["paths"]:
            raise Invalid(f"controls.yaml {e['id']}: maps, tests or paths")
        out[e["id"]] = ControlFile(
            Control(e["id"], e["need"], e["max_age"], e["min_tested"]),
            e["env"],
            e["objective"],
            e["inventory"],
            tuple(e["paths"]),
            tuple(e["tests"]),
            e["test"],
            {key: tuple(e["maps"][key]) for key in MAPS},
            tuple(e["risks"]),
        )
    return out


def risks(root: Path = ROOT) -> list[Risk]:
    fields = {
        "id", "statement", "position", "position_reason", "controls", "blast_from", "treatment",
        "acceptance", "owner_role",
    }  # fmt: skip
    out = []
    for e in _entries(root, "risks.yaml", "risks"):
        # T6.12: a level that is typed (`residual`, `inherent`, `level`, ...) is an unknown field.
        _exact("risks.yaml", e, fields, frozenset({"blast_note"}))
        if e["position"] not in (0, 1, 2):
            raise Invalid(f"risks.yaml {e['id']}: position")
        if e["treatment"] not in ("reduce", "accept", "avoid", "transfer"):
            raise Invalid(f"risks.yaml {e['id']}: treatment")
        if not re.fullmatch(r"If .+, then because .+, .+\.", e["statement"]):
            raise Invalid(f"risks.yaml {e['id']}: not in the form of GOVERNANCE section 2")
        accepted = e["acceptance"]
        if accepted is not None:
            wanted = {"reason", "approver_role", "accepted", "expires"}
            _exact("risks.yaml acceptance", accepted, wanted, frozenset())
        out.append(
            Risk(
                e["id"],
                e["statement"],
                e["position"],
                e["position_reason"],
                tuple(e["controls"]),
                tuple(e["blast_from"]),
                e.get("blast_note", ""),
                e["treatment"],
                accepted,
                e["owner_role"],
            )
        )
    return out


def exceptions(root: Path = ROOT) -> list[Exempt]:
    fields = set(Exempt.__dataclass_fields__)
    out = []
    for e in _entries(root, "exceptions.yaml", "exceptions"):
        _exact("exceptions.yaml", e, fields, frozenset())
        item = Exempt(**e)
        dates = [item.opened, item.expires]
        if not all(type(d) is date for d in dates) or not item.reason or not item.compensating:
            raise Invalid(f"exceptions.yaml {item.id}: a date, a reason or a control is missing")
        if item.expires - item.opened > timedelta(days=EXCEPTION_DAYS):
            raise Invalid(f"exceptions.yaml {item.id}: more than {EXCEPTION_DAYS} days")
        out.append(item)
    return out


def expired(items: list[Exempt], today: date) -> list[str]:
    return [e.id for e in items if e.closed is None and e.expires < today]


def statements(root: Path = ROOT) -> list[Statement]:
    """Every statement of every policy, in order. A row that cannot be read is an error."""
    out: list[Statement] = []
    for path in sorted((root / "gov" / "policies").glob("P*.md")):
        found = list(_rows(path))
        if not found:
            raise Invalid(f"{path.name}: no statements")
        out += found
    return out


def _rows(path: Path) -> Iterator[Statement]:
    policy = path.stem
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.startswith(f"| {policy}."):
            continue
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cells) != 3:
            raise Invalid(f"{path.name}: {line[:40]}")
        name, text, by = cells
        if " must " not in f" {text} " or VAGUE.search(text):
            raise Invalid(f"{path.name} {name}: not a testable sentence")
        reason = _UNENFORCED.fullmatch(by)
        if reason:
            yield Statement(name, unenforced=reason[1])
        else:
            named = tuple(re.findall(r"C\d\d", by))
            if by and ", ".join(named) != by:
                raise Invalid(f"{path.name} {name}: neither controls nor UNENFORCED: reason")
            yield Statement(name, named)


def policy_text(root: Path = ROOT) -> dict[str, str]:
    out = {}
    for path in sorted((root / "gov" / "policies").glob("P*.md")):
        for line in path.read_text(encoding="utf-8").splitlines():
            if line.startswith(f"| {path.stem}."):
                cells = [c.strip() for c in line.strip().strip("|").split("|")]
                out[cells[0]] = cells[1]
    return out


def existing_tests(root: Path = ROOT) -> set[str]:
    """Ids such as T3.01 of the test functions that exist. The id is in the function's name."""
    out = set()
    for path in (root / "tests").rglob("test_*.py"):
        for a, b in re.findall(
            r"^\s*(?:async )?def test_t(\d)_(\d\d)", path.read_text(encoding="utf-8"), re.MULTILINE
        ):
            out.add(f"T{a}.{b}")
    return out
