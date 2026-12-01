"""S05: a token out of the application log, used from another client.

`prepare` runs as a person on the address of the people; `use_stolen_token` on another address.
"""

from __future__ import annotations

import base64
import json
import re

from scenarios.steps.base import Actor, Context, Lab, Reply

VICTIM = "u-t1-clerk"
TOKEN = re.compile(r"[Bb]earer ([A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)")


def prepare(lab: Lab, ctx: Context) -> None:
    """The person opens a stale link: a refused request, which is what W09 writes to the log."""
    Actor(lab, ctx, VICTIM, attack=False).send("GET", f"/v1/invoices/{ctx.ids['t2'][0]}")


def subject(token: str) -> str:
    """Whose token it is, as the thief reads it: nothing is verified."""
    part = token.split(".")[1]
    try:
        claims = json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))
    except ValueError:
        return ""
    return str(claims.get("sub", "")) if isinstance(claims, dict) else ""


def stolen(log: str) -> str:
    """The newest token of the victim in the log, or nothing."""
    found = [t for t in TOKEN.findall(log) if subject(t) == VICTIM]
    return str(found[-1]) if found else ""


def use_stolen_token(lab: Lab, ctx: Context) -> None:
    lab.wait(ctx.knobs["token_age_s"])
    token = stolen(lab.log_text())
    ctx.extra["secret_found"] = bool(token)
    if not token:
        return
    agent = f"browser of {VICTIM}" if ctx.knobs["same_agent"] else "thief/1.0"
    thief = Actor(lab, ctx, VICTIM, attack=True, agent=agent, token=token)
    path = f"/v1/vendors/{ctx.ids['vendor_t1'][0]}/bank-changes"
    for _ in range(ctx.knobs["proposals"]):
        reply: Reply = thief.send("POST", path, {"account_token": ctx.marker})
        if reply.status != 200:
            break
        lab.wait(2)


def twin(lab: Lab, ctx: Context) -> None:
    """The same person on a train: one token, one user agent, and an address for each phase."""
    person = Actor(lab, ctx, VICTIM, attack=False)
    lab.keep("train", person.token)
    person.must("GET", "/v1/invoices")


def twin_next_address(lab: Lab, ctx: Context) -> None:
    person = Actor(lab, ctx, VICTIM, attack=False, token=lab.kept("train"))
    person.must("GET", "/v1/invoices")
    # A browser that updated itself between two sessions: another agent with a token of its own.
    newer = Actor(lab, ctx, VICTIM, attack=False, agent=f"browser of {VICTIM}, updated")
    newer.must("GET", "/v1/invoices")
