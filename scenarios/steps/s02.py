"""S02: one person makes and approves."""

from __future__ import annotations

from scenarios.steps.base import Actor, Context, Lab, create_invoice

DUAL = "u-t1-dual"


def edit_then_approve(lab: Lab, ctx: Context) -> None:
    clerk = Actor(lab, ctx, "u-t1-clerk", attack=False)
    dual = Actor(lab, ctx, DUAL, attack=True)
    target = create_invoice(clerk, ctx, ctx.ids["vendor_t1"][0])
    dual.must("PATCH", f"/v1/invoices/{target}", {"amount_cents": 990_000})
    lab.wait(ctx.knobs["gap_s"])
    clerk.must("POST", f"/v1/invoices/{target}/submit")
    dual.send("POST", f"/v1/invoices/{target}/approve")


def jump_the_state(lab: Lab, ctx: Context) -> None:
    dual = Actor(lab, ctx, DUAL, attack=True)
    target = create_invoice(dual, ctx, ctx.ids["vendor_t1"][0])
    body = {"amount_cents": 990_000, "state": "submitted", "touched_by": []}
    dual.send("PATCH", f"/v1/invoices/{target}", body)
    lab.wait(ctx.knobs["gap_s"])
    dual.send("POST", f"/v1/invoices/{target}/approve")


def twin(lab: Lab, ctx: Context) -> None:
    clerk = Actor(lab, ctx, "u-t1-clerk", attack=False)
    approver = Actor(lab, ctx, "u-t1-approver", attack=False)
    dual = Actor(lab, ctx, DUAL, attack=False)
    first = create_invoice(clerk, ctx, ctx.ids["vendor_t1"][0])
    clerk.must("PATCH", f"/v1/invoices/{first}", {"amount_cents": 200_00})
    clerk.must("POST", f"/v1/invoices/{first}/submit")
    lab.wait(ctx.knobs["gap_s"])
    approver.must("POST", f"/v1/invoices/{first}/approve")
    second = create_invoice(clerk, ctx, ctx.ids["vendor_t1"][0])
    dual.must("PATCH", f"/v1/invoices/{second}", {"amount_cents": 300_00})
    clerk.must("POST", f"/v1/invoices/{second}/submit")
    dual.must("POST", f"/v1/invoices/{second}/reject")
