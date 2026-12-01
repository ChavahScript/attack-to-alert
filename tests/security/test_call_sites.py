"""T2.15: each route's source calls `check()` exactly once, with its own action, before it returns
or writes (SPEC 5.5, 5.6). The source is read by the test and not printed."""

from __future__ import annotations

import ast
import inspect
import textwrap
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from tests.security.allow_table import ROUTES, TABLE
from tests.support import ROOT, TestDatabase, needs, running_api

needs("payables/routes.py", "payables/app.py")

pytestmark = pytest.mark.db
PUBLIC = {("GET", "/healthz"), ("GET", "/v1/download")}


@pytest.fixture
def endpoints(database: TestDatabase, tmp_path: Path) -> Iterator[dict[tuple[str, str], Any]]:
    with running_api(database, tmp_path) as api:
        yield {
            (method, route.path): route.endpoint
            for route in api.app.routes
            for method in getattr(route, "methods", None) or ()
        }


def body(endpoint: Any) -> ast.AST:
    tree = ast.parse(textwrap.dedent(inspect.getsource(endpoint)))
    function = tree.body[0]
    assert isinstance(function, ast.FunctionDef | ast.AsyncFunctionDef)
    return ast.Module(function.body, [])


def checks(tree: ast.AST) -> list[ast.Call]:
    def name(call: ast.Call) -> str:
        return getattr(call.func, "attr", None) or getattr(call.func, "id", "")

    return [n for n in ast.walk(tree) if isinstance(n, ast.Call) and name(n) == "check"]


def texts(tree: ast.AST) -> list[ast.Constant]:
    return [n for n in ast.walk(tree) if isinstance(n, ast.Constant) and isinstance(n.value, str)]


def problems(tree: ast.AST, action: str) -> list[str]:
    found = []
    calls = checks(tree)
    if len(calls) != 1:
        return [f"check() is called {len(calls)} times"]
    named = {t.value for t in texts(calls[0])} & (set(TABLE) | {"invoice.delete"})
    if named != {action}:
        found.append(f"check() names {sorted(named)}")
    line = calls[0].lineno
    if any(isinstance(n, ast.Return) and n.lineno < line for n in ast.walk(tree)):
        found.append("a return stands before check()")
    for text in texts(tree):
        words = text.value.upper().split()
        if words[:1] and words[0] in ("INSERT", "UPDATE", "DELETE") and text.lineno < line:
            found.append("a writing statement stands before check()")
    return found


def test_t2_15_inventory(endpoints: dict[tuple[str, str], Any]) -> None:
    assert set(endpoints) == set(ROUTES.values()) | PUBLIC


def test_t2_15_each_route_asks_once_with_its_own_action(
    endpoints: dict[tuple[str, str], Any],
) -> None:
    found = {action: problems(body(endpoints[route]), action) for action, route in ROUTES.items()}
    assert {action: p for action, p in found.items() if p} == {}


def test_t2_15_no_route_calls_authorize_itself() -> None:
    names = []
    for path in sorted((ROOT / "payables").glob("*.py")):
        for node in ast.walk(ast.parse(path.read_text())):
            if isinstance(node, ast.Call):
                called = getattr(node.func, "attr", None) or getattr(node.func, "id", "")
                if called == "authorize":
                    names.append(path.name)
    assert len(names) == 1, "check() is the only caller of authorize()"
    assert names[0] != "routes.py"


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ("x = 1\nreturn x", "check() is called 0 times"),
        ("check(p, 'invoice.edit', r)\nreturn 1", "check() names ['invoice.edit']"),
        ("if x:\n    return 1\ncheck(p, 'invoice.read', r)\nreturn 2", "a return stands before"),
        ("tx.execute('UPDATE x SET y')\ntx.check('invoice.read')", "a writing statement stands"),
        ("check('invoice.read')\ncheck('invoice.read')", "check() is called 2 times"),
    ],
)
def test_t2_15_planted_routes_are_found(source: str, expected: str) -> None:
    tree = ast.parse("def route():\n" + textwrap.indent(source, "    ")).body[0]
    assert isinstance(tree, ast.FunctionDef)
    found = problems(ast.Module(tree.body, []), "invoice.read")
    assert any(expected in p for p in found), found
