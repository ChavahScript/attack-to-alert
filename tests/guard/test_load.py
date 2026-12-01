"""SPEC 3.5: the scope file."""

from __future__ import annotations

from pathlib import Path

import pytest

from tests.support import ROOT, needs

needs("roe/guard.py", "roe/load.py")

from roe.guard import Attempt, Scope, World, authorise  # noqa: E402
from roe.load import ScopeError, load_scope  # noqa: E402

GOOD = """\
owner: owner of the lab
signed_on: "2027-03-28"
window: [1806278400, 1806364800]
hosts: [api, idp]
ports: [8000, 8081]
subnet: 172.30.77.0/24
actions: [S01, HEALTH]
banned: [FLOOD]
max_requests: 2000
max_per_second: 20
"""


def load(tmp_path: Path, text: str) -> Scope | None:
    path = tmp_path / "scope.yaml"
    path.write_text(text)
    return load_scope(path)


def ask(scope: Scope | None) -> str:
    attempt = Attempt("http://api:8000/", "S01", 1806300000, 0, 0)
    world = World(False, frozenset(), lambda _: ["172.30.77.10"], lambda *_: True)
    return authorise(scope, attempt, world).reason


def test_example_scope_is_refused() -> None:
    assert ask(load_scope(ROOT / "roe" / "scope.example.yaml")) == "no_scope"


def test_example_scope_has_the_fields_of_the_interface() -> None:
    scope = load_scope(ROOT / "roe" / "scope.example.yaml")
    assert scope is not None
    assert (scope.owner, scope.signed_on) == ("", "")


def test_a_written_scope_is_read(tmp_path: Path) -> None:
    scope = load(tmp_path, GOOD)
    assert scope == Scope(
        owner="owner of the lab",
        signed_on="2027-03-28",
        window=(1806278400, 1806364800),
        hosts=frozenset({"api", "idp"}),
        ports=frozenset({8000, 8081}),
        subnet="172.30.77.0/24",
        actions=frozenset({"S01", "HEALTH"}),
        banned=frozenset({"FLOOD"}),
        max_requests=2000,
        max_per_second=20,
    )
    assert ask(scope) == "allowed"


def test_a_missing_file_is_no_scope(tmp_path: Path) -> None:
    assert ask(load_scope(tmp_path / "none.yaml")) == "no_scope"


@pytest.mark.parametrize(
    "text",
    [
        GOOD + "extra: 1\n",
        GOOD + "Owner: somebody\n",
        GOOD + "max_request: 5000\n",
        "owner: x\n",
        "",
        "[1, 2]",
        "owner: [",
    ],
)
def test_unknown_keys_and_other_forms_are_errors(tmp_path: Path, text: str) -> None:
    with pytest.raises(ScopeError):
        load(tmp_path, text)
