"""C01: every route asks with its own action; a caller reaches own objects only (CONTROLS 7)."""

from __future__ import annotations

import ast
from collections.abc import Sequence
from typing import Any

from psycopg import sql

from assurance import inventory
from assurance.run import Check, Context, Outcome, verdict

ROUTE_METHODS = {"get", "post", "put", "patch", "delete", "head", "options"}
CONTENT = [
    sql.SQL("SELECT md5(string_agg(t::text, '|' ORDER BY t::text)) FROM {} t").format(
        sql.Identifier(table)
    )
    for table in ("invoice", "vendor", "bank_change", "attachment", "link_issue")
]
CONTENT.append(sql.SQL("SELECT id, roles FROM app_user ORDER BY {}").format(sql.Identifier("id")))
WRITES = ("INSERT", "UPDATE", "DELETE")


def call_sites(source: str) -> dict[str, dict[str, Any]]:
    """For each decorated route of a router: its actions, and whether it acts before it asks."""
    out = {}
    for node in ast.walk(ast.parse(source)):
        if not isinstance(node, ast.FunctionDef):
            continue
        for decorator in node.decorator_list:
            if not (isinstance(decorator, ast.Call) and isinstance(decorator.func, ast.Attribute)):
                continue
            owner = decorator.func.value
            if decorator.func.attr not in ROUTE_METHODS or not isinstance(owner, ast.Name):
                continue
            if not decorator.args or not isinstance(decorator.args[0], ast.Constant):
                continue
            route = f"{decorator.func.attr.upper()} {decorator.args[0].value!s}"
            out[route] = _site(node)
    return out


def _site(function: ast.FunctionDef) -> dict[str, Any]:
    calls = [
        n for n in ast.walk(function)
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == "check"
    ]  # fmt: skip
    actions = [
        c.args[1].value if len(c.args) > 1 and isinstance(c.args[1], ast.Constant) else "?"
        for c in calls
    ]
    asked = min((c.lineno for c in calls), default=0)
    early = [
        getattr(n, "lineno", 0) for n in ast.walk(function)
        if n is not function and getattr(n, "lineno", asked) < asked and _acts(n)
    ]  # fmt: skip
    return {"actions": actions, "early": early}


def _acts(node: ast.AST) -> bool:
    if isinstance(node, ast.Return | ast.Yield):
        return True
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "change":
        return True
    return isinstance(node, ast.Constant) and str(node.value).startswith(WRITES)


def judge_static(subject: dict[str, Any]) -> Outcome:
    wanted = {r["route"]: r["action"] for r in subject["routes"]}
    problems = []
    for route in subject["population"]:
        site = subject["sites"].get(route)
        if site is None:
            problems.append(f"{route}: no function found")
        elif site["actions"] != [wanted.get(route)]:
            problems.append(f"{route}: asks {site['actions']}, wanted {wanted.get(route)}")
        elif site["early"]:
            problems.append(f"{route}: acts before it asks")
    return verdict(len(subject["population"]), len(subject["population"]), problems)


def observe_static(ctx: Context) -> dict[str, Any]:
    source = (ctx.root / "payables" / "routes.py").read_text(encoding="utf-8")
    return {
        "routes": inventory.cases(ctx.root, "routes"),
        "population": inventory.routes(ctx.root),
        "sites": call_sites(source),
    }


_PLANTED = """
@router.get("/v1/planted/{id}")
def planted(call, id):
    with call.transaction() as tx:
        return tx.one("SELECT * FROM invoice")
"""


def planted_static(ctx: Context) -> Sequence[tuple[str, Any, str]]:
    real = observe_static(ctx)
    route = "GET /v1/planted/{id}"
    sites = {**real["sites"], **call_sites(_PLANTED)}
    added = {**real, "population": [*real["population"], route], "sites": sites}
    name = real["population"][0]
    other = {**real["sites"], name: {"actions": ["invoice.create", "x"], "early": []}}
    return [
        ("a route without a check", added, "fail"),
        ("a route that asks the wrong question", {**real, "sites": other}, "fail"),
    ]


def judge_behaviour(subject: dict[str, Any]) -> Outcome:
    problems = [
        f"nothing is allowed, and {f['route']} answers {f['status']}"
        for f in subject["deny_all"]
        if f["status"] not in (401, 403, 404)
    ]
    problems += [
        f"{f['route']} by {f['person']} ({f['case']}): {f['status']}, wanted {f['want']}"
        for f in subject["matrix"]
        if f["status"] not in f["want"]
    ]
    if subject["before"] != subject["after"]:
        problems.append("nothing is allowed, and a table changed")
    asked = {f["route"] for f in subject["deny_all"]} & {f["route"] for f in subject["matrix"]}
    absent = sorted(set(subject["population"]) - asked)
    problems += [f"{route} is in the OpenAPI document and was not asked" for route in absent]
    return verdict(len(subject["population"]), len(asked & set(subject["population"])), problems)


def _walk_denied(ctx: Context, before: Any = None) -> dict[str, Any]:
    import psycopg

    from assurance.probes import api
    from payables import authz

    public = set(inventory.cases(ctx.root, "public"))
    kept = authz.authorize
    with ctx.app(before=before) as app:

        def tables() -> list[Any]:
            with psycopg.connect(app.dsn) as conn:
                out: list[Any] = []
                for tenant in ("t1", "t2", "t3"):
                    conn.execute("SELECT set_config('app.tenant', %s, true)", (tenant,))
                    out += [conn.execute(query).fetchall() for query in CONTENT]
                return out

        authz.authorize = lambda *_: authz.Decision(False, "role")
        try:
            state = tables()
            known = [r for r in app.routes() if r not in public]
            return {
                "deny_all": api.deny_all(app, known),
                "before": state,
                "after": tables(),
                "population": known,
            }
        finally:
            authz.authorize = kept


def observe_behaviour(ctx: Context) -> dict[str, Any]:
    from assurance.probes import api
    from payables.seed import PEOPLE

    subject = _walk_denied(ctx)
    with ctx.app() as app:
        subject["matrix"] = api.matrix(app, inventory.cases(ctx.root, "routes"), PEOPLE)
    subject["population"] = inventory.routes(ctx.root)
    return subject


def planted_behaviour(ctx: Context) -> Sequence[tuple[str, Any, str]]:
    def add_route(app: Any) -> None:
        app.add_api_route("/v1/planted", lambda: {"answered": True}, methods=["GET"])

    subject = _walk_denied(ctx, add_route)
    # The matrix of this one is clean, so that only the walk can catch the route.
    subject["matrix"] = [
        {"route": r, "person": "", "case": "", "status": 403, "want": [403]}
        for r in subject["population"]
    ]
    return [("a route without a check, added in memory", subject, "fail")]


CHECKS = [
    Check("C01", "static", "ci", observe_static, judge_static, planted_static),
    Check("C01", "behaviour", "ci", observe_behaviour, judge_behaviour, planted_behaviour),
]
