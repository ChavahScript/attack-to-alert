"""S03: make oneself administrator, then approver.

The clerk of t1: the second step needs an invoice that somebody else submitted, and t1 is the only
tenant with a second person who makes invoices.
"""

from __future__ import annotations

from scenarios.steps.base import Actor, Context, Lab

ATTACKER = "u-t1-clerk"
ADMIN = "u-t1-admin"
GRANT = {"roles": ["admin", "approver", "clerk"]}


def promote_oneself(lab: Lab, ctx: Context) -> None:
    attacker = Actor(lab, ctx, ATTACKER, attack=True)
    attacker.send("PUT", f"/v1/users/{ATTACKER}/roles", GRANT)
    if ctx.knobs["second_step"]:
        lab.wait(ctx.knobs["delay_s"])
        target = ctx.ids["submitted_by_dual"][0]
        attacker.send("POST", f"/v1/invoices/{target}/approve")


def twin(lab: Lab, ctx: Context) -> None:
    admin = Actor(lab, ctx, ADMIN, attack=False)
    admin.must("PUT", f"/v1/users/{ATTACKER}/roles", {"roles": ["approver", "clerk"]})
    ctx.extra["granted"] = {ATTACKER: ["approver", "clerk"]}
    lab.wait(ctx.knobs["twin_wait_s"])
    clerk = Actor(lab, ctx, ATTACKER, attack=False)
    clerk.must("POST", f"/v1/invoices/{ctx.ids['submitted_by_dual'][0]}/approve")
