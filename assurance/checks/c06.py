"""C06: a tampered audit trail is noticed, with an anchor from outside (CONTROLS 7)."""

from __future__ import annotations

import copy
import json
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from assurance import inventory
from assurance.run import Check, Context, Outcome, verdict


def outside_anchors(subject: dict[str, Any]) -> list[Any]:
    """The anchors the collector kept in its own file. Never anything from the database."""
    from collector.chain import Point

    return [Point(int(p["sequence"]), str(p["hash"])) for p in subject["anchors"]]


def found(subject: dict[str, Any]) -> list[str]:
    """Faults of the stored chain, as the collector's own check names them."""
    from collector.chain import Stored, walk

    rows = [Stored(int(n), text.encode("utf-8"), p, h) for n, text, p, h in subject["rows"]]
    anchors = outside_anchors(subject)
    return [f"{f.kind} at {f.sequence}" for f in walk(rows, anchors)]


def tampered(subject: dict[str, Any], case: str) -> dict[str, Any]:
    """A copy with one change. `cut` also rewrites the head, which is the last row that is left."""
    copied = copy.deepcopy(subject)
    copied["exam"] = False
    rows = copied["rows"]
    middle = len(rows) // 2
    if case == "deleted":
        del rows[middle]
    elif case == "edited":
        rows[middle][1] = rows[middle][1].replace("{", '{"x":1,', 1)
    elif case == "moved":
        rows[middle][0], rows[middle - 1][0] = rows[middle - 1][0], rows[middle][0]
    elif case == "cut":
        del rows[-max(2, len(rows) // 4) :]
    else:
        raise ValueError(f"no such case: {case}")
    copied["head"] = {"sequence": rows[-1][0], "hash": rows[-1][3]}
    return copied


def judge(subject: dict[str, Any]) -> Outcome:
    population, tested = subject["population"], 0
    problems = [f"the stored chain: {f}" for f in found(subject)]
    if len(subject["rows"]) < 8 or not subject["anchors"]:
        problems.append("too few events, or no anchor")
    if subject["exam"]:
        for case in population:
            tested += 1
            if not found(tampered(subject, case)):
                problems.append(f"{case}: not noticed")
        refused = subject["catalog"]["tamper"]
        problems += [f"payables_app may {k} audit events" for k in refused if not refused[k]]
        if len(refused) != 3 or subject["catalog"]["anchors_here"]:
            problems.append("the application's container can reach the anchors, or was not asked")
    else:
        tested = len(population)
    return verdict(len(population), tested, problems)


def with_anchor(rows: list[list[Any]], every: int) -> list[dict[str, Any]]:
    """Anchors as a collector that read these rows would have kept."""
    kept = [{"sequence": r[0], "hash": r[3]} for r in rows if r[0] % every == 0]
    return [*kept, {"sequence": rows[-1][0], "hash": rows[-1][3]}]


def observe_ci(ctx: Context) -> dict[str, Any]:
    import psycopg

    from assurance.probes import catalog
    from migrations.apply import open_cluster

    with ctx.app() as app:
        for _ in range(6):
            app.call("u-t1-clerk", "GET /v1/invoices")
        cluster = open_cluster()
        assert cluster is not None
        admin = psycopg.conninfo.make_conninfo(cluster[0], dbname=_name(app.dsn))
        with psycopg.connect(admin) as conn:
            rows = conn.execute(
                "SELECT sequence, event::text, prev_hash, hash FROM audit_event ORDER BY sequence"
            ).fetchall()
        facts = [list(r) for r in rows]
        return {
            "rows": facts,
            "anchors": with_anchor(facts, 5),
            "catalog": catalog.facts(app.dsn),
            "population": inventory.cases(ctx.root, "tamper"),
            "exam": True,
        }


def _name(dsn: str) -> str:
    from psycopg.conninfo import conninfo_to_dict

    return str(conninfo_to_dict(dsn)["dbname"])


def observe_lab(ctx: Context) -> dict[str, Any]:
    probes: Path = ctx.root / "assurance" / "probes"
    chain = json.loads(ctx.in_container("collector", probes / "chain.py"))
    return {
        **chain,
        "catalog": json.loads(ctx.in_container("api", probes / "catalog.py")),
        "population": inventory.cases(ctx.root, "tamper"),
        "exam": True,
    }


def made_chain(ctx: Context) -> dict[str, Any]:
    """Twelve chained events made here, with anchors outside, as they must be."""
    from payables.events import canonical, chain_hash, make_event

    rows: list[list[Any]] = []
    before = bytes(32)
    for number in range(1, 13):
        body = canonical({**make_event("invoice.read"), "log_name": "api", "sequence": number})
        after = chain_hash(before, body)
        rows.append([number, body.decode("utf-8"), before.hex(), after.hex()])
        before = after
    refused = dict.fromkeys(("DELETE", "UPDATE", "TRUNCATE"), True)
    return {
        "rows": rows,
        "anchors": with_anchor(rows, 5),
        "catalog": {"tamper": refused, "anchors_here": False},
        "population": inventory.cases(ctx.root, "tamper"),
        "exam": True,
    }


def planted(ctx: Context) -> Sequence[tuple[str, Any, str]]:
    cut = tampered(made_chain(ctx), "cut")
    granted = made_chain(ctx)
    granted["catalog"]["tamper"]["DELETE"] = False
    granted["exam"] = True
    return [
        ("the tail cut and the head row rewritten", cut, "fail"),
        ("the application may delete", granted, "fail"),
    ]


CHECKS = [
    Check("C06", "behaviour", "ci", observe_ci, judge, planted),
    Check("C06", "live", "lab", observe_lab, judge, planted),
]
