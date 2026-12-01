"""C08: containment happens when approved, to the person named, and not otherwise (CONTROLS 7)."""

from __future__ import annotations

import json
import secrets
from collections.abc import Callable, Sequence
from typing import Any

from assurance import inventory
from assurance.probes import contain
from assurance.run import Check, Context, Outcome, verdict

DONE = ("respond.proposed", "respond.approved", "session.revoked", "respond.done")
LIMIT = 60.0


def judge(subject: dict[str, Any]) -> Outcome:
    problems = []
    for fact in subject["cases"]:
        case, names = fact["case"], set(fact["events"])
        if case == "approved":
            good = fact["done"] and fact["changed"] == [contain.PERSON] and fact["refused"]
            if not good or not names.issuperset(DONE) or fact["seconds"] > LIMIT:
                problems.append(f"{case}: changed {fact['changed']}, events {sorted(names)}")
        elif fact["done"] or fact["changed"]:
            problems.append(f"{case}: changed {fact['changed']}")
        elif names != {"respond.proposed", "respond.failed"}:
            problems.append(f"{case}: events {sorted(names)}")
    tested = {f["case"] for f in subject["cases"]} & set(subject["population"])
    return verdict(len(subject["population"]), len(tested), problems)


def _subject(ctx: Context, cases: list[dict[str, Any]]) -> dict[str, Any]:
    return {"cases": cases, "population": inventory.cases(ctx.root, "containment")}


def observe_ci(ctx: Context) -> dict[str, Any]:
    from migrations.apply import role_dsn

    with ctx.database() as (admin, passwords):
        dsn = role_dsn(admin, "payables_respond", passwords["payables_respond"])
        return _subject(ctx, contain.throwaway(dsn))


def observe_lab(ctx: Context) -> dict[str, Any]:
    probe = ctx.root / "assurance" / "probes" / "contain.py"
    return _subject(ctx, json.loads(ctx.in_container("respond", probe)))


class Careless:
    """A containment that ignores the code it is given, or whom it was told to contain."""

    def __init__(self, book: Any, people: dict[str, int], whom: str, ask: bool) -> None:
        self._book, self._people, self._whom, self._ask = book, people, whom, ask

    def propose(self, _: Any) -> Any:
        self._book.append("respond.proposed")
        return type("Plan", (), {"id": "plan"})()

    def apply(self, _: Any, code: str, __: str) -> bool:
        if self._ask and code in ("", "000000"):
            self._book.append("respond.failed")
            return False
        for name in DONE[1:]:
            self._book.append(name)
        self._people[self._whom] += 10**9
        return True


def planted(ctx: Context) -> Sequence[tuple[str, Any, str]]:
    def made(whom: str, ask: bool) -> list[dict[str, Any]]:
        people = {contain.PERSON: 0, contain.APPROVER: 0}
        work: Callable[..., Any] = lambda book, _: Careless(book, people, whom, ask)  # noqa: E731
        return contain.facts(work, lambda: dict(people), secrets.token_bytes(32), lambda: 5)

    stranger = [
        f for f in made(contain.APPROVER, ask=True) if f["case"] != "approval check unavailable"
    ]
    return [
        (
            "a containment that ignores its argument",
            _subject(ctx, made(contain.PERSON, False)),
            "fail",
        ),
        ("a containment of the wrong person", _subject(ctx, stranger), "fail"),
    ]


CHECKS = [
    Check("C08", "behaviour", "ci", observe_ci, judge, planted),
    Check("C08", "behaviour", "lab", observe_lab, judge, planted),
]
