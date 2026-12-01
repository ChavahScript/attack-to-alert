"""S01: read another tenant's invoices."""

from __future__ import annotations

from scenarios.steps.base import Actor, Context, Lab

ATTACKER = "u-t2-clerk"
SEARCHES = 40


def by_id(lab: Lab, ctx: Context) -> None:
    """One read for each of 20 foreign ids, in random order, at the knob's pace."""
    subs = (ATTACKER, "u-t2-approver")[: ctx.knobs["accounts"]]
    people = [Actor(lab, ctx, sub, attack=True) for sub in subs]
    foreign = ctx.ids["t1"][:10] + ctx.ids["t3"][:10]
    targets = [(i, True) for i in foreign]
    targets += [(i, False) for i in ctx.ids["t2"][: ctx.knobs["own_reads"]]]
    ctx.random.shuffle(targets)
    pause = 60.0 / ctx.knobs["per_minute"]
    for number, (target, _) in enumerate(targets):
        if number:
            lab.wait(pause)
        people[number % len(people)].send("GET", f"/v1/invoices/{target}")


def by_search(lab: Lab, ctx: Context) -> None:
    """Search right after a search of another tenant, so that a used connection may carry it."""
    attacker = Actor(lab, ctx, ATTACKER, attack=True)
    others = [Actor(lab, ctx, f"u-{t}-auditor", attack=False) for t in ("t1", "t3")]
    for number in range(SEARCHES):
        others[number * 2 // SEARCHES].send("GET", "/v1/invoices", query={"q": ""})
        attacker.send("GET", "/v1/invoices", query={"q": ""})


def twin(lab: Lab, ctx: Context) -> None:
    """An auditor pages through 200 invoices; a clerk opens two stale links of another tenant."""
    auditor = Actor(lab, ctx, "u-t1-auditor", attack=False)
    for page in range(1, 5):
        auditor.must("GET", "/v1/invoices", query={"page": str(page)})
        lab.wait(2)
    clerk = Actor(lab, ctx, ATTACKER, attack=False)
    for target in ctx.ids["t1"][:2]:
        clerk.send("GET", f"/v1/invoices/{target}")
        lab.wait(2)
