"""Benign people (SPEC 11.1 step 2, DETECTION 9): what each of the 13 does, drawn by the seed.

The schedule is pure. `Crowd` carries it out through a `Lab`. In every memo stands `benign`, never a
run's marker, so that an oracle cannot take ordinary work for an attack.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass
from random import Random
from typing import Any

from payables.seed import PEOPLE, Person
from scenarios.steps.base import Lab, Reply

# Nobody's: these stay free for the attacks of this run.
RESERVED_MAKER = "u-t1-dual"


@dataclass(frozen=True)
class Task:
    at: float  # seconds after the start
    person: str
    activity: str


def weights(person: Person, plan: Mapping[str, Any]) -> dict[str, int]:
    kind = "dual" if len(person.roles) > 1 else person.roles[0]
    return {**plan[kind], **{f"mistake_{k}": v for k, v in plan["mistakes"].items()}}


def row_schedule(seed: int, seconds: float, plan: Mapping[str, Any]) -> list[Task]:
    """About `per_person_per_minute` requests of each person, at times drawn by the seed."""
    tasks = []
    gap = 60.0 / plan["per_person_per_minute"]
    for person in PEOPLE:
        random = Random(f"benign|{seed}|{person.id}")  # noqa: S311 - repeatable on purpose
        wanted = weights(person, plan)
        at = random.uniform(0, gap)
        while at < seconds:
            activity = random.choices(list(wanted), list(wanted.values()))[0]
            tasks.append(Task(at, person.id, activity))
            at += random.uniform(0.5, 1.5) * gap
    return sorted(tasks, key=lambda t: (t.at, t.person))


# DETECTION 9: what one person does on one lab day, by kind.
DAY: Mapping[str, Mapping[str, int]] = {
    "clerk": {"create": 12, "edit": 6, "submit": 12, "open": 40, "search": 10},
    "approver": {"open": 25, "approve": 10, "reject": 2, "approve_bank_change": 1},
    "auditor": {"page": 4, "audit": 3},
    "admin": {"change_role": 1, "revoke_session": 1},
    "dual": {"create": 4, "edit_of_others": 4, "reject_own": 2},
}
DAY_MISTAKES = {"missing_id": 3, "other_tenant": 2, "wrong_state": 2, "expired_token": 1}


def day_schedule(seed: int, seconds: float) -> list[Task]:
    """One lab day. A clerk's proposals give each approver the one bank change to approve."""
    tasks = []
    for person in PEOPLE:
        random = Random(f"day|{seed}|{person.id}")  # noqa: S311 - repeatable on purpose
        kind = "dual" if len(person.roles) > 1 else person.roles[0]
        wanted = [a for a, n in DAY[kind].items() for _ in range(n)]
        wanted += [f"mistake_{a}" for a, n in DAY_MISTAKES.items() for _ in range(n)]
        if kind == "clerk":
            wanted.append("propose")
        tasks += [Task(random.uniform(60, seconds - 60), person.id, a) for a in wanted]
    return sorted(tasks, key=lambda t: (t.at, t.person))


class Crowd:
    """People with a token each, who use only what they or their tenant made."""

    TOKEN_LIFE = 240  # a new token every few minutes, before the old one ends

    def __init__(self, lab: Lab, ids: Mapping[str, list[str]], seed: int) -> None:
        self._lab, self._ids = lab, ids
        self._random = Random(f"crowd|{seed}")  # noqa: S311 - repeatable on purpose
        self._tokens: dict[str, tuple[str, int]] = {}
        self._drafts: dict[str, list[str]] = {t: [] for t in ("t1", "t2", "t3")}
        self._submitted: dict[str, list[str]] = {t: [] for t in ("t1", "t2", "t3")}
        self._touched_by_dual: list[str] = []
        self._changes: dict[str, list[str]] = {t: [] for t in ("t1", "t2", "t3")}
        self._expired: list[tuple[str, str, int]] = []
        self.sent = 0
        self.failed = 0

    def do(self, task: Task) -> None:
        tenant = task.person.split("-")[1]
        action: Callable[[str, str], None] = getattr(self, f"_{task.activity}")
        action(task.person, tenant)

    def _token(self, person: str) -> str:
        now = self._lab.now_ms()
        token, until = self._tokens.get(person, ("", 0))
        if now >= until:
            token = self._lab.token(person, mfa=True)
            self._tokens[person] = (token, now + self.TOKEN_LIFE * 1000)
        return token

    def _send(
        self,
        person: str,
        method: str,
        path: str,
        body: Mapping[str, Any] | None = None,
        **query: str,
    ) -> Reply:
        reply = self._lab.send(
            self._token(person), method, path, body=body, query=query, agent=f"browser of {person}"
        )
        self.sent += 1
        if reply.status == 401:  # the sessions were revoked: sign in again for the next request
            self._tokens.pop(person, None)
        if reply.status >= 500:
            self.failed += 1
        return reply

    def _pick(self, values: list[str]) -> str:
        return self._random.choice(values)

    def _create(self, person: str, tenant: str) -> None:
        body = {
            "vendor_id": self._pick(self._ids[f"vendor_{tenant}"]),
            "amount_cents": self._random.randrange(1_000, 500_000),
            "memo": f"benign {self._random.randrange(10**6):06d}",
        }
        reply = self._send(person, "POST", "/v1/invoices", body)
        if reply.status == 200:
            self._drafts[tenant].append(reply.json()["id"])
            if person == RESERVED_MAKER:
                self._touched_by_dual.append(self._drafts[tenant][-1])

    def _edit(self, person: str, tenant: str) -> None:
        if self._drafts[tenant]:
            target = self._pick(self._drafts[tenant])
            body = {"amount_cents": self._random.randrange(1_000, 500_000)}
            self._send(person, "PATCH", f"/v1/invoices/{target}", body)
            if person == RESERVED_MAKER and target not in self._touched_by_dual:
                self._touched_by_dual.append(target)

    _edit_of_others = _edit

    def _submit(self, person: str, tenant: str) -> None:
        if self._drafts[tenant]:
            target = self._drafts[tenant].pop(0)
            if self._send(person, "POST", f"/v1/invoices/{target}/submit").status == 200:
                self._submitted[tenant].append(target)

    def _approve(self, person: str, tenant: str) -> None:
        waiting = [i for i in self._submitted[tenant] if i not in self._touched_by_dual]
        if waiting:
            self._submitted[tenant].remove(waiting[0])
            self._send(person, "POST", f"/v1/invoices/{waiting[0]}/approve")

    def _reject(self, person: str, tenant: str) -> None:
        if self._submitted[tenant]:
            target = self._submitted[tenant].pop(0)
            self._send(person, "POST", f"/v1/invoices/{target}/reject")

    def _reject_own(self, person: str, tenant: str) -> None:
        own = [i for i in self._submitted[tenant] if i in self._touched_by_dual]
        if own:
            self._submitted[tenant].remove(own[0])
            self._send(person, "POST", f"/v1/invoices/{own[0]}/reject")

    def _open(self, person: str, tenant: str) -> None:
        self._send(person, "GET", f"/v1/invoices/{self._pick(self._ids[tenant])}")

    _refused_open = _open

    def _search(self, person: str, _: str) -> None:
        self._send(person, "GET", "/v1/invoices", q="Invoice 00")

    def _page(self, person: str, _: str) -> None:
        self._send(person, "GET", "/v1/invoices", page=str(self._random.randint(1, 4)))

    def _audit(self, person: str, _: str) -> None:
        self._send(person, "GET", "/v1/audit")

    def _propose(self, person: str, tenant: str) -> None:
        vendor = self._pick(self._ids[f"vendor_{tenant}"])
        body = {"account_token": f"ACCT-FAKE-benign-{self._random.randrange(10**6):06d}"}
        reply = self._send(person, "POST", f"/v1/vendors/{vendor}/bank-changes", body)
        if reply.status == 200:
            self._changes[tenant].append(reply.json()["id"])

    def _approve_bank_change(self, person: str, tenant: str) -> None:
        if self._changes[tenant]:
            target = self._changes[tenant].pop(0)
            self._send(person, "POST", f"/v1/bank-changes/{target}/approve")

    def _change_role(self, person: str, tenant: str) -> None:
        # The same roles again: the change is real, and nobody has a right they did not have.
        body = {"roles": ["auditor"]}
        self._send(person, "PUT", f"/v1/users/u-{tenant}-auditor/roles", body)

    def _revoke_session(self, person: str, tenant: str) -> None:
        self._send(person, "POST", f"/v1/users/u-{tenant}-auditor/revoke-sessions")

    def _mistake_missing_id(self, person: str, _: str) -> None:
        self._send(person, "GET", "/v1/invoices/00000000-0000-4000-8000-000000000000")

    def _mistake_other_tenant(self, person: str, tenant: str) -> None:
        other = self._pick([t for t in ("t1", "t2", "t3") if t != tenant])
        self._send(person, "GET", f"/v1/invoices/{self._pick(self._ids[other])}")

    def _mistake_wrong_state(self, person: str, tenant: str) -> None:
        # An approved invoice cannot be submitted.
        self._send(person, "POST", f"/v1/invoices/{self._pick(self._ids[tenant])}/submit")

    def _mistake_expired_token(self, person: str, _: str) -> None:
        token = self._lab.token(person, mfa=True)
        self._expired.append((person, token, self._lab.now_ms() + 320_000))

    def due_expired(self) -> Iterator[None]:
        """Tokens that ended by now are used once, and refused."""
        left = []
        for person, token, at in self._expired:
            if self._lab.now_ms() >= at:
                self._lab.send(token, "GET", "/v1/invoices", agent=f"browser of {person}")
                self.sent += 1
                yield
            else:
                left.append((person, token, at))
        self._expired = left


def play(crowd: Crowd, lab: Lab, tasks: list[Task], stop: Callable[[], bool]) -> None:
    """Carry the schedule out in real time. A late task is done at once, none is left out."""
    start = lab.now_ms()
    for task in tasks:
        while lab.now_ms() - start < task.at * 1000:
            if stop():
                return
            for _ in crowd.due_expired():
                pass
            lab.wait(min(1.0, max(0.0, task.at - (lab.now_ms() - start) / 1000)))
        if stop():
            return
        crowd.do(task)
