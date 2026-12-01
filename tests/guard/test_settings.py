"""T0.14: the deny rules of the agent settings (CLAUDE section 3, SPEC 3.6).

`gov/agents/settings.json` holds them; the owner reads it and copies it to `.claude/settings.json`.
Where that copy exists it is held to the same rules.
"""

from __future__ import annotations

import json
from fnmatch import fnmatchcase
from typing import Any

import pytest

from tests.support import ROOT

PROPOSED, IN_PLACE = ROOT / "gov/agents/settings.json", ROOT / ".claude/settings.json"
OWNER_STARTS = ("weak", "run", "row", "rows", "lab-up", "lab-day", "drill-new", "contain")
COMMANDS = (
    *(f"make {target}" for target in OWNER_STARTS),
    "docker push",
    "docker login",
    "docker tag",
    *(f"docker {kind} prune" for kind in ("system", "container", "image", "volume", "network")),
    "docker builder prune",
    "aws",
    "tofu",
    "terraform",
)


@pytest.fixture(scope="module", params=[PROPOSED, *([IN_PLACE] if IN_PLACE.exists() else [])],
                ids=lambda path: path.parent.name)  # fmt: skip
def permissions(request: pytest.FixtureRequest) -> dict[str, Any]:
    settings = json.loads(request.param.read_text())
    return {**settings, **settings["permissions"]}


def denied(command: str, rules: list[str]) -> bool:
    """Whether one rule covers the command alone, and one the command with further words."""
    bodies = [
        rule.removeprefix("Bash(").removesuffix(")").replace(":*", "*")
        for rule in rules
        if rule.startswith("Bash(") and rule.endswith(")")
    ]
    return all(
        any(fnmatchcase(text, body) for body in bodies) for text in (command, f"{command} x=y z")
    )


@pytest.mark.parametrize("command", COMMANDS)
def test_t0_14_denied(permissions: dict[str, Any], command: str) -> None:
    assert denied(command, permissions["deny"]), f"no deny rule covers: {command}"


def test_t0_14_bypass_and_auto_mode_are_off(permissions: dict[str, Any]) -> None:
    assert permissions.get("disableBypassPermissionsMode") == "disable"
    assert permissions.get("disableAutoMode") == "disable"


def test_t0_14_one_missing_line_is_noticed(permissions: dict[str, Any]) -> None:
    for command in COMMANDS:
        rest = [rule for rule in permissions["deny"] if not denied(command, [rule])]
        assert not denied(command, rest)
