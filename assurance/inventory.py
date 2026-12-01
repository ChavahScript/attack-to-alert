"""Populations, from somewhere the test does not produce (SPEC 12.1, 12.5).

A population that cannot be read here is None: the status is then computed with 0 and never green.
"""

from __future__ import annotations

import re
import tomllib
from collections.abc import Callable
from pathlib import Path
from typing import Any

import yaml

from assurance import gov

TABLES = (
    "SELECT DISTINCT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace"
    " JOIN pg_attribute a ON a.attrelid = c.oid WHERE n.nspname = 'public'"
    " AND c.relkind IN ('r', 'p') AND a.attname = 'tenant' AND NOT a.attisdropped ORDER BY 1"
)


def cases(root: Path, key: str) -> list[Any]:
    return list(gov.read(root, "cases.yaml")[key])


def routes(root: Path) -> list[str]:
    """Routes that need a token, from the OpenAPI document of the application."""
    from fastapi import FastAPI

    from payables.app import create_app

    app = create_app(_no_deps())
    assert isinstance(app, FastAPI)
    paths = app.openapi()["paths"]
    found = {f"{method.upper()} {path}" for path, methods in paths.items() for method in methods}
    return sorted(found - set(cases(root, "public")))


def _no_deps() -> Any:
    """Enough for `create_app` to register routes; nothing is answered with it."""
    import logging

    from payables.door import Deps

    none: Any = None
    return Deps(none, none, none, none, b"", {}, "", None, lambda: 0, logging.Logger("none"))


def tenant_tables(root: Path) -> list[str] | None:
    """Tables with a tenant column, from the catalog of a database made from `migrations/`.

    In the lab the check itself reads the catalog of the running database (checks/c02.py).
    """
    from assurance.run import Context, NotRun

    try:
        import psycopg

        with Context(root).database() as (dsn, _), psycopg.connect(dsn) as conn:
            return [row[0] for row in conn.execute(TABLES).fetchall()]
    except (NotRun, OSError):
        return None


def state_actions(root: Path) -> list[str]:
    """Actions for which the allow table of SPEC 7.3 names a state."""
    text = (root / "docs" / "SPEC.md").read_text(encoding="utf-8")
    table = text.partition("### 7.3 Allow table")[2].partition("### 7.4")[0]
    rows = re.findall(r"^\| `([a-z_.]+)` \| \w+ \| (\w+) \|", table, re.MULTILINE)
    if not rows:
        raise gov.Invalid("docs/SPEC.md 7.3: no rows")
    return [action for action, state in rows if state != "any"]


def rules_and_sources(root: Path) -> list[str]:
    from payables.events import SOURCES

    return [p.stem for p in sorted((root / "rules").glob("R*.yml"))] + list(SOURCES)


def compose_images(root: Path) -> list[str]:
    """Images the compose file names, defaults of variables filled in, without the digest."""
    config = yaml.safe_load((root / "lab" / "compose.yaml").read_text(encoding="utf-8"))
    out = set()
    for service in config["services"].values():
        image = re.sub(r"\$\{\w+:-([^}]*)\}", r"\1", service["image"])
        out.add(image.partition("@")[0])
    return sorted(out)


def scan_targets(root: Path) -> list[str]:
    return ["uv.lock", *compose_images(root)]


def locked_packages(root: Path) -> list[str]:
    """Third-party packages of uv.lock."""
    with (root / "uv.lock").open("rb") as file:
        packages = tomllib.load(file)["package"]
    return sorted(p["name"] for p in packages if "registry" in p.get("source", {}))


INVENTORIES: dict[str, Callable[[Path], list[str] | None]] = {
    "routes": routes,
    "tenant_tables": tenant_tables,
    "state_actions": state_actions,
    "token_cases": lambda root: cases(root, "tokens"),
    "decisions": lambda root: [f"{r} {w}" for r in routes(root) for w in ("allow", "deny")],
    "tamper_cases": lambda root: cases(root, "tamper"),
    "rules_and_sources": rules_and_sources,
    "containment_cases": lambda root: cases(root, "containment"),
    "scan_targets": scan_targets,
}


def population(root: Path, control: gov.ControlFile) -> int | None:
    found = INVENTORIES[control.inventory](root)
    return None if found is None else len(found)
