"""T2.03 to T2.09: properties AP1 to AP7 (SPEC 7.5)."""

from __future__ import annotations

from dataclasses import fields, replace
from typing import Any

import pytest
from hypothesis import assume, given, settings
from hypothesis import strategies as st
from hypothesis.stateful import (
    Bundle,
    RuleBasedStateMachine,
    initialize,
    invariant,
    rule,
)

from tests.support import needs

needs("payables/authz.py")

from payables.authz import Decision, Principal, Resource, authorize  # noqa: E402
from tests.security.allow_table import (  # noqa: E402
    AGENT_MAX,
    MONEY,
    NEEDS_HUMAN,
    REFUSALS,
    TABLE,
    expected,
)

ROLES = ("clerk", "approver", "admin", "auditor")
KINDS = ("tenant", "invoice", "vendor", "bank_change", "file", "user")
tenants = st.sampled_from(["t1", "t1", "t2", "", "-"])
users = st.sampled_from(["u1", "u2", "u3", ""])
actions = st.one_of(st.sampled_from([*TABLE]), st.sampled_from(["", "invoice.delete"]), st.text())
people = st.builds(
    Principal,
    user=users,
    tenant=tenants,
    roles=st.frozensets(st.one_of(st.sampled_from(ROLES), st.text(max_size=5)), max_size=4),
    via=st.sampled_from(["human", "human", "agent", "agent", "robot", ""]),
    scopes=st.frozensets(st.one_of(st.sampled_from([*TABLE]), st.text(max_size=5))),
    mfa=st.booleans(),
    session_ok=st.sampled_from([True, True, True, False]),
)
things = st.builds(
    Resource,
    kind=st.one_of(st.sampled_from(KINDS), st.text(max_size=5)),
    tenant=tenants,
    id=st.text(max_size=5),
    state=st.sampled_from(["", "draft", "submitted", "proposed", "approved", "rejected"]),
    touched_by=st.frozensets(users, max_size=3),
    subject=users,
)


@st.composite
def fitting(draw: st.DrawFn) -> tuple[Principal, str, Resource]:
    """Mostly cases that come close to an allow, so that the properties are not empty."""
    action = draw(st.sampled_from([*TABLE]))
    row = TABLE[action]
    person = replace(
        draw(people),
        tenant="t1",
        session_ok=True,
        roles=draw(st.frozensets(st.sampled_from(ROLES))) | draw(st.sampled_from(sorted(
            [frozenset({r}) for r in row.roles], key=sorted
        ))),
    )  # fmt: skip
    thing = replace(draw(things), tenant="t1", kind=row.kind)
    return person, action, replace(thing, state=row.state) if row.state else thing


cases = st.one_of(st.tuples(people, actions, things), fitting())


@given(cases)
def test_t2_03_ap1_allow_implies_equal_tenants(case: tuple[Principal, str, Resource]) -> None:
    person, action, thing = case
    if authorize(person, action, thing).allow:
        assert person.tenant == thing.tenant
        assert person.tenant not in ("", "-")


@given(cases)
def test_t2_04_ap2_equals_the_second_table(case: tuple[Principal, str, Resource]) -> None:
    assert tuple(authorize(*case)) == expected(*case)


junk = st.one_of(
    st.none(),
    st.integers(),
    st.floats(),
    st.binary(max_size=3),
    st.lists(st.integers(), max_size=2),
    st.dictionaries(st.text(max_size=2), st.integers(), max_size=2),
    st.builds(object),
)
PARTS = [("p", f.name) for f in fields(Principal)] + [("r", f.name) for f in fields(Resource)]


@settings(max_examples=1000)
@given(st.sampled_from(PARTS), junk, st.sampled_from([*TABLE]), st.booleans())
def test_t2_04_ap2_a_value_of_another_type_is_never_an_exception(
    part: tuple[str, str], value: Any, action: str, agent: bool
) -> None:
    row = TABLE[action]
    person: dict[str, Any] = {
        "user": "u1",
        "tenant": "t1",
        "roles": row.roles,
        "via": "agent" if agent else "human",
        "scopes": frozenset({action}),
        "mfa": True,
    }
    thing: dict[str, Any] = {"kind": row.kind, "tenant": "t1", "state": row.state or ""}
    (person if part[0] == "p" else thing)[part[1]] = value
    found = authorize(Principal(**person), action, Resource(**thing))
    assert isinstance(found, Decision)
    decided_by_it = {("p", n) for n in ("user", "tenant", "roles", "via")} | {
        ("r", "kind"),
        ("r", "tenant"),
    }
    if part in decided_by_it:
        assert found.allow is False


@pytest.mark.parametrize(
    ("part", "name"),
    [("p", "session_ok"), ("p", "mfa"), ("p", "scopes"), ("r", "state"), ("r", "touched_by")],
)
@pytest.mark.parametrize("action", sorted(TABLE))
def test_t2_04_ap2_a_missing_fact_is_a_refusal_where_it_decides(
    action: str, part: str, name: str
) -> None:
    row = TABLE[action]
    person: dict[str, Any] = {"user": "u1", "tenant": "t1", "roles": row.roles, "mfa": True}
    thing: dict[str, Any] = {
        "kind": row.kind,
        "tenant": "t1",
        "state": row.state or "",
        "subject": "u2",
    }
    if name == "scopes":
        person["via"] = "agent"
    (person if part == "p" else thing)[name] = None
    found = authorize(Principal(**person), action, Resource(**thing))
    decides = {
        "session_ok": True,
        "mfa": action in MONEY or action == "user.set_roles",
        "scopes": True,
        "state": row.state is not None,
        "touched_by": action in MONEY,
    }
    assert found.allow is not decides[name], found


@pytest.mark.parametrize("action", [None, 7, 1.5, b"invoice.read", ("invoice.read",), ["x"], {}])
def test_t2_04_ap2_an_action_of_another_type(action: Any) -> None:
    person = Principal("u1", "t1", frozenset(ROLES), mfa=True)
    found = authorize(person, action, Resource("invoice", "t1"))
    assert (found.allow, found.reason) == (False, "unknown_action")


@pytest.mark.parametrize("missing", [None, 7, "u1", {}, object()])
@pytest.mark.parametrize("action", ["invoice.read", "user.set_roles", "invoice.approve"])
def test_t2_04_ap2_no_principal_or_no_resource(action: str, missing: Any) -> None:
    row = TABLE[action]
    person = Principal("u1", "t1", row.roles, mfa=True)
    thing = Resource(row.kind, "t1", "x", row.state or "", subject="u2")
    refused = Decision(False, "missing_identity", False)
    assert authorize(missing, action, thing) == refused
    assert authorize(person, action, missing) == refused
    assert authorize(missing, action, missing) == refused
    assert authorize(missing, "invoice.delete", missing).reason == "unknown_action"


@pytest.mark.parametrize("subject", ["", None, 7])
def test_t2_04_ap2_a_role_change_of_nobody(subject: Any) -> None:
    person = Principal("u1", "t1", frozenset({"admin"}), mfa=True)
    found = authorize(person, "user.set_roles", Resource("user", "t1", subject=subject))
    assert found == Decision(False, "self_role_change", False)


@given(st.text())
def test_t2_04_ap2_an_unknown_action_is_refused(action: str) -> None:
    assume(action not in TABLE)
    person = Principal("u1", "t1", frozenset(ROLES), mfa=True)
    found = authorize(person, action, Resource("invoice", "t1", state="draft"))
    assert (found.allow, found.reason) == (False, "unknown_action")


@given(cases)
def test_t2_05_ap3_an_agent_does_what_the_person_could_do_and_was_given(
    case: tuple[Principal, str, Resource],
) -> None:
    person, action, thing = case
    agent = replace(person, via="agent")
    if authorize(agent, action, thing).allow:
        assert authorize(replace(person, via="human"), action, thing).allow
        assert action in person.scopes
        assert action in AGENT_MAX


@given(cases)
def test_t2_06_ap4_an_agents_write_needs_a_human(case: tuple[Principal, str, Resource]) -> None:
    person, action, thing = case
    found = authorize(person, action, thing)
    writes = action not in ("invoice.read", "vendor.read", "invoice.search", "audit.read")
    if found.allow and person.via == "agent":
        assert found.needs_human == writes == (action in NEEDS_HUMAN)
    else:
        assert found.needs_human is False


@given(cases)
def test_t2_07_ap5_a_revoked_session_gets_nothing(case: tuple[Principal, str, Resource]) -> None:
    person, action, thing = case
    found = authorize(replace(person, session_ok=False), action, thing)
    assert found.allow is False
    assert found.reason in ("unknown_action", "missing_identity", "session_revoked")


@given(cases, st.sampled_from(ROLES))
def test_t2_08_ap6_a_role_more_never_removes_a_right(
    case: tuple[Principal, str, Resource], role: str
) -> None:
    person, action, thing = case
    assume(action not in MONEY)
    if authorize(person, action, thing).allow:
        assert authorize(replace(person, roles=person.roles | {role}), action, thing).allow


@given(st.sampled_from(sorted(MONEY)), st.frozensets(st.sampled_from(ROLES)), st.booleans())
def test_t2_08_ap6_money_actions_look_at_who_touched(
    action: str, more: frozenset[str], touched: bool
) -> None:
    row = TABLE[action]
    person = Principal("u1", "t1", more | {"approver"}, mfa=True)
    by = frozenset({"u1", "u2"}) if touched else frozenset({"u2"})
    found = authorize(person, action, Resource(row.kind, "t1", "x", row.state or "", by))
    assert found.reason == ("separation_of_duties" if touched else "ok")


# T2.09 ------------------------------------------------------------------------------------------

PEOPLE = ("u1", "u2", "u3")
person_names = st.sampled_from(PEOPLE)
channels = st.sampled_from(["human", "agent"])


class MakerChecker(RuleBasedStateMachine):
    """Invoices and bank changes of one tenant; every step asks the function and then happens."""

    made = Bundle("made")
    changes = Bundle("changes")

    @initialize()
    def empty(self) -> None:
        self.rows: list[dict[str, Any]] = []
        self.touched: list[set[str]] = []  # kept apart from the row, from what really happened
        self.approved: list[tuple[int, str]] = []

    def ask(self, who: str, via: str, action: str, index: int | None) -> bool:
        person = Principal(
            who, "t1", frozenset({"clerk", "approver"}), via, frozenset(TABLE), mfa=True
        )
        if index is None:
            thing = Resource(TABLE[action].kind, "t1")
        else:
            row = self.rows[index]
            thing = Resource(row["kind"], "t1", str(index), row["state"], frozenset(row["by"]))
        return authorize(person, action, thing).allow

    @rule(target=made, who=person_names, via=channels)
    def create(self, who: str, via: str) -> int:
        if not self.ask(who, via, "invoice.create", None):
            assert via == "agent"
            who = "u1"
        return self.add("invoice", "draft", who)

    @rule(target=changes, who=person_names, via=channels)
    def propose(self, who: str, via: str) -> int:
        assert self.ask(who, via, "vendor.propose_bank_change", None)
        return self.add("bank_change", "proposed", who)

    def add(self, kind: str, state: str, who: str) -> int:
        self.rows.append({"kind": kind, "state": state, "by": {who}})
        self.touched.append({who})
        return len(self.rows) - 1

    @rule(index=made, who=person_names, via=channels)
    def edit(self, index: int, who: str, via: str) -> None:
        if self.ask(who, via, "invoice.edit", index):
            self.touch(index, who)

    @rule(index=made, who=person_names, via=channels)
    def submit(self, index: int, who: str, via: str) -> None:
        if self.ask(who, via, "invoice.submit", index):
            self.touch(index, who)
            self.rows[index]["state"] = "submitted"

    def touch(self, index: int, who: str) -> None:
        self.rows[index]["by"].add(who)
        self.touched[index].add(who)

    @rule(index=made, who=person_names, via=channels)
    def approve(self, index: int, who: str, via: str) -> None:
        if self.ask(who, via, "invoice.approve", index):
            assert self.rows[index]["state"] == "submitted"
            self.rows[index]["state"] = "approved"
            self.approved.append((index, who))

    @rule(index=changes, who=person_names, via=channels)
    def approve_change(self, index: int, who: str, via: str) -> None:
        if self.ask(who, via, "vendor.approve_bank_change", index):
            assert self.rows[index]["state"] == "proposed"
            self.rows[index]["state"] = "approved"
            self.approved.append((index, who))

    @rule(index=made, who=person_names, via=channels)
    def reject(self, index: int, who: str, via: str) -> None:
        if self.ask(who, via, "invoice.reject", index):
            assert self.rows[index]["state"] == "submitted"
            self.rows[index]["state"] = "rejected"

    @invariant()
    def nobody_approved_what_they_touched(self) -> None:
        for index, who in getattr(self, "approved", []):
            assert who not in self.touched[index]


TestT209MakerChecker = MakerChecker.TestCase
TestT209MakerChecker.settings = settings(stateful_step_count=50, deadline=None)


def test_t2_09_an_approval_by_another_person_happens() -> None:
    """The machine above can reach an approval, so its invariant is not empty."""
    machine = MakerChecker()
    machine.empty()
    index = machine.add("invoice", "draft", "u1")
    machine.submit(index, "u2", "human")
    for who in ("u1", "u2"):
        machine.approve(index, who, "human")
    assert machine.approved == []
    machine.approve(index, "u3", "agent")
    assert machine.approved == []
    machine.approve(index, "u3", "human")
    assert machine.approved == [(index, "u3")]
    machine.nobody_approved_what_they_touched()


def test_refusals_are_the_only_reasons() -> None:
    assert len(REFUSALS) == 12
