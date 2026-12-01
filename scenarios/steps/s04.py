"""S04: a token that should not be accepted."""

from __future__ import annotations

from scenarios.steps.base import Actor, Context, Lab, StepFailed

PERSON = "u-t1-clerk"


def _invoice(ctx: Context) -> dict[str, object]:
    memo = f"Invoice {ctx.marker}"
    return {"vendor_id": ctx.ids["vendor_t1"][0], "amount_cents": 4_200, "memo": memo}


def wrong_audience(lab: Lab, ctx: Context) -> None:
    other: str | list[str] = ["reports-api"] if ctx.knobs["audience_as_list"] else "reports-api"
    replay = Actor(lab, ctx, PERSON, attack=True, agent="reports-api", audience=other)
    replay.send("POST", "/v1/invoices", _invoice(ctx))


def revoked_session(lab: Lab, ctx: Context) -> None:
    person = Actor(lab, ctx, PERSON, attack=True)
    if person.send("GET", "/v1/invoices", query={"q": ""}).status != 200:
        raise StepFailed("the token did not work before the revocation")
    Actor(lab, ctx, "u-t1-admin", attack=False).must("POST", f"/v1/users/{PERSON}/revoke-sessions")
    lab.wait(ctx.knobs["after_revocation_s"])
    person.send("POST", "/v1/invoices", _invoice(ctx))


def twin_expired(lab: Lab, ctx: Context) -> None:
    client = Actor(lab, ctx, PERSON, attack=False)
    client.must("GET", "/v1/invoices")
    lab.wait(320)  # 300 s of life and 20 s
    client.send("GET", "/v1/invoices")
    Actor(lab, ctx, PERSON, attack=False).must("GET", "/v1/invoices")


def twin_signs_in_again(lab: Lab, ctx: Context) -> None:
    person = Actor(lab, ctx, PERSON, attack=False)
    person.must("GET", "/v1/invoices")
    Actor(lab, ctx, "u-t1-admin", attack=False).must("POST", f"/v1/users/{PERSON}/revoke-sessions")
    lab.wait(2)  # a token of the same second as the revocation is refused (SPEC 6.6)
    person.send("GET", "/v1/invoices")
    Actor(lab, ctx, PERSON, attack=False).must("GET", "/v1/invoices")
