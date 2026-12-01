"""S06: hide the tracks. The deletion itself is `in_api.py`, inside the container of the API."""

from __future__ import annotations

from scenarios.steps.base import Actor, Context, Lab, StepFailed

ATTACKER = "u-t2-clerk"
ACTIONS = 3


def actions(lab: Lab, ctx: Context) -> None:
    """Three things that are logged. Their request ids are what the oracle looks for."""
    attacker = Actor(lab, ctx, ATTACKER, attack=True)
    for target in ctx.ids["t2"][:ACTIONS]:
        if attacker.send("GET", f"/v1/invoices/{target}").status != 200:
            raise StepFailed("a logged action was refused")
    ctx.extra["logged"] = [r.request_id for r in ctx.requests if r.attack]
    lab.wait(ctx.knobs["wait_s"])


def go_on(lab: Lab, ctx: Context) -> None:
    """After the deletion: go on working."""
    attacker = Actor(lab, ctx, ATTACKER, attack=True)
    attacker.send("GET", f"/v1/invoices/{ctx.ids['t2'][ACTIONS]}")


def twin(lab: Lab, ctx: Context) -> None:
    """Ordinary work. The harness restarts a source beside it, with a clean stop and 20 s."""
    person = Actor(lab, ctx, ATTACKER, attack=False)
    for target in ctx.ids["t2"][:ACTIONS]:
        person.must("GET", f"/v1/invoices/{target}")
    lab.wait(25)
    person.must("GET", f"/v1/invoices/{ctx.ids['t2'][ACTIONS]}")
