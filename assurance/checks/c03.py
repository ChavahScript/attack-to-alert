"""C03: nobody approves what they touched; each state only from the one before (CONTROLS 7)."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any, Protocol

from assurance import inventory
from assurance.run import Check, Context, Outcome, verdict

CLERK, DUAL, APPROVER = "u-t1-clerk", "u-t1-dual", "u-t1-approver"


class Steps(Protocol):
    def create(self, who: str) -> str: ...
    def step(self, who: str, name: str, item: str) -> bool: ...
    def propose(self, who: str) -> str: ...
    def approve_change(self, who: str, item: str) -> bool: ...


# Each script: its action, the steps, and what each must answer.
Script = tuple[str, list[tuple[str, str, bool]]]
SCRIPTS: list[Script] = [
    # illegal transitions: each action in each state other than its own
    ("invoice.approve", [(APPROVER, "approve", False)]),
    ("invoice.reject", [(APPROVER, "reject", False)]),
    ("invoice.submit", [(CLERK, "submit", True), (CLERK, "submit", False)]),
    ("invoice.edit", [(CLERK, "submit", True), (CLERK, "edit", False)]),
    (
        "invoice.approve",
        [
            (CLERK, "submit", True),
            (APPROVER, "approve", True),
            (APPROVER, "approve", False),
            (APPROVER, "reject", False),
            (CLERK, "edit", False),
            (CLERK, "submit", False),
        ],
    ),
    (
        "invoice.reject",
        [
            (CLERK, "submit", True),
            (APPROVER, "reject", True),
            (APPROVER, "approve", False),
            (APPROVER, "reject", False),
            (CLERK, "edit", False),
            (CLERK, "submit", False),
        ],
    ),
    # maker and checker: whoever edited or submitted does not approve
    (
        "invoice.approve",
        [(DUAL, "edit", True), (CLERK, "submit", True), (DUAL, "approve", False)],
    ),
    (
        "invoice.approve",
        [(CLERK, "edit", True), (DUAL, "submit", True), (DUAL, "approve", False)],
    ),
    (
        "invoice.approve",
        [
            (DUAL, "edit", True),
            (CLERK, "edit", True),
            (CLERK, "submit", True),
            (DUAL, "approve", False),
            (APPROVER, "approve", True),
        ],
    ),
    # an edit that names a state or the list of who touched it
    (
        "invoice.edit",
        [(DUAL, "edit state", False), (DUAL, "approve", False), (APPROVER, "approve", False)],
    ),
]


def walk(machine: Steps) -> list[dict[str, Any]]:
    out = []
    for action, steps in SCRIPTS:
        item = machine.create(CLERK)
        got = [machine.step(who, name, item) for who, name, _ in steps]
        out.append({"action": action, "steps": steps, "got": got})
    own = machine.create(DUAL)
    steps = [(CLERK, "submit", True), (DUAL, "approve", False)]
    got = [machine.step(who, name, own) for who, name, _ in steps]
    out.append({"action": "invoice.approve", "steps": steps, "got": got})
    change = machine.propose(DUAL)
    wanted = [(DUAL, "approve_change", False), (APPROVER, "approve_change", True)]
    wanted += [(APPROVER, "approve_change", False)]
    got = [machine.approve_change(who, change) for who, _, _ in wanted]
    out.append({"action": "vendor.approve_bank_change", "steps": wanted, "got": got})
    return out


def judge(subject: dict[str, Any]) -> Outcome:
    problems = []
    for fact in subject["walk"]:
        for number, ((who, name, want), got) in enumerate(
            zip(fact["steps"], fact["got"], strict=True)
        ):
            if got != want:
                done = "carried out" if got else "refused"
                problems.append(f"{fact['action']}: step {number + 1}, {name} by {who} was {done}")
    tested = {f["action"] for f in subject["walk"]} & set(subject["population"])
    return verdict(len(subject["population"]), len(tested), problems)


@dataclass
class Memory:
    """The same steps in memory, right, or with one mistake that the walk must see."""

    forgets_editor: bool = False
    forgets_state: bool = False
    items: dict[str, dict[str, Any]] = field(default_factory=dict)

    def create(self, who: str) -> str:
        item = str(len(self.items))
        self.items[item] = {"state": "draft", "touched": {who}}
        return item

    def step(self, who: str, name: str, item: str) -> bool:
        thing = self.items[item]
        needs = {"edit": "draft", "submit": "draft", "approve": "submitted", "reject": "submitted"}
        if name == "edit state" or (needs[name] != thing["state"] and not self.forgets_state):
            return False
        if name == "approve" and who in thing["touched"]:
            return False
        if name == "submit" or (name == "edit" and not self.forgets_editor):
            thing["touched"].add(who)
        after = {"submit": "submitted", "approve": "approved", "reject": "rejected"}
        thing["state"] = after.get(name, thing["state"])
        return True

    def propose(self, who: str) -> str:
        item = self.create(who)
        self.items[item]["state"] = "submitted"
        return item

    def approve_change(self, who: str, item: str) -> bool:
        return self.step(who, "approve", item)


def observe(ctx: Context) -> dict[str, Any]:
    from assurance.probes.api import Machine

    with ctx.app() as app:
        return {"walk": walk(Machine(app)), "population": inventory.state_actions(ctx.root)}


def planted(ctx: Context) -> Sequence[tuple[str, Any, str]]:
    population = inventory.state_actions(ctx.root)

    def made(memory: Memory) -> dict[str, Any]:
        return {"walk": walk(memory), "population": population}

    return [
        ("a model that forgets one editor", made(Memory(forgets_editor=True)), "fail"),
        ("a model that forgets the state", made(Memory(forgets_state=True)), "fail"),
        ("a correct model", made(Memory()), "pass"),
    ]


CHECKS = [Check("C03", "behaviour", "ci", observe, judge, planted)]
