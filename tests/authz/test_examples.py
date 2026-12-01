"""T2.01 and T2.11: the examples of SPEC 7.4 and the order of the refusals (SPEC 7.2)."""

from __future__ import annotations

import itertools
from collections.abc import Callable
from typing import Any

import pytest

from tests.support import needs

needs("payables/authz.py")

from payables.authz import Decision, Principal, Resource, authorize  # noqa: E402
from tests.security.allow_table import REFUSALS  # noqa: E402

CLERK = {"user": "u-t1-clerk", "tenant": "t1", "roles": frozenset({"clerk"})}
APPROVER = {"user": "u-t1-approver", "tenant": "t1", "roles": frozenset({"approver"})}
AUDITOR = {"user": "u-t1-auditor", "tenant": "t1", "roles": frozenset({"auditor"})}
ADMIN = {"user": "u-t1-admin", "tenant": "t1", "roles": frozenset({"admin"})}
DUAL = {"user": "u-t1-dual", "tenant": "t1", "roles": frozenset({"clerk", "approver"})}
BY_CLERK, BY_DUAL = frozenset({"u-t1-clerk"}), frozenset({"u-t1-dual"})


def agent(*scopes: str) -> dict[str, Any]:
    return {"via": "agent", "scopes": frozenset(scopes)}


def invoice(tenant: str = "t1", **more: Any) -> Resource:
    return Resource("invoice", tenant, "i-1", **more)


def submitted(touched: frozenset[str]) -> Resource:
    return invoice(state="submitted", touched_by=touched)


SELF = Resource("user", "t1", "u-t1-admin", subject="u-t1-admin")
VENDOR = Resource("vendor", "t1", "v-1")

AX: dict[str, tuple[dict[str, Any], str, Resource, str]] = {
    "AX01": (CLERK, "invoice.read", invoice(), "allow"),
    "AX02": (CLERK, "invoice.read", invoice("t2"), "other_tenant"),
    "AX03": ({**CLERK, "session_ok": False}, "invoice.read", invoice("t2"), "session_revoked"),
    "AX04": (CLERK, "invoice.delete", invoice("t2"), "unknown_action"),
    "AX05": ({**CLERK, "user": ""}, "invoice.read", invoice(), "missing_identity"),
    "AX06": ({**CLERK, "via": "robot"}, "invoice.read", invoice("t2"), "unknown_channel"),
    "AX07": (CLERK, "invoice.read", VENDOR, "wrong_kind"),
    "AX08": (AUDITOR, "invoice.approve", invoice(state="draft"), "role"),
    "AX09": ({**APPROVER, "mfa": True}, "invoice.approve", invoice(state="draft"), "state"),
    "AX10": (
        {**DUAL, "mfa": True},
        "invoice.approve",
        submitted(BY_DUAL),
        "separation_of_duties",
    ),
    "AX11": (DUAL, "invoice.approve", submitted(BY_DUAL), "separation_of_duties"),
    "AX12": (APPROVER, "invoice.approve", submitted(BY_CLERK), "mfa_required"),
    "AX13": ({**APPROVER, "mfa": True}, "invoice.approve", submitted(BY_CLERK), "allow"),
    "AX14": (DUAL, "invoice.reject", submitted(BY_DUAL), "allow"),
    "AX15": ({**ADMIN, "mfa": True}, "user.set_roles", SELF, "self_role_change"),
    "AX16": (ADMIN, "user.set_roles", SELF, "mfa_required"),
    "AX17": ({**CLERK, **agent()}, "invoice.read", invoice(), "agent_scope"),
    "AX18": (
        {**CLERK, **agent("vendor.propose_bank_change")},
        "vendor.propose_bank_change",
        VENDOR,
        "allow, needs_human",
    ),
    "AX19": (
        {**AUDITOR, **agent("vendor.propose_bank_change")},
        "vendor.propose_bank_change",
        VENDOR,
        "role",
    ),
    "AX20": (
        {**CLERK, **agent("invoice.create")},
        "invoice.create",
        Resource("tenant", "t1"),
        "agent_scope",
    ),
    "AX21": (CLERK, "invoice.read", invoice("-"), "other_tenant"),
    "AX22": ({**CLERK, "session_ok": False}, "invoice.read", invoice("-"), "session_revoked"),
    "AX23": ({**CLERK, "tenant": "-"}, "invoice.read", invoice("-"), "missing_identity"),
}


def test_t2_01_table_is_complete() -> None:
    assert list(AX) == [f"AX{n:02d}" for n in range(1, 24)]


@pytest.mark.parametrize("row", AX)
def test_t2_01_examples(row: str) -> None:
    person, action, resource, text = AX[row]
    if text.startswith("allow"):
        wanted = Decision(True, "ok", text == "allow, needs_human")
    else:
        wanted = Decision(False, text, False)
    assert authorize(Principal(**person), action, resource) == wanted


def test_t2_01_defaults_of_the_interface() -> None:
    person = Principal("u", "t1")
    assert (person.roles, person.scopes) == (frozenset(), frozenset())
    assert (person.via, person.mfa, person.session_ok) == ("human", False, True)
    resource = Resource("invoice", "t1")
    assert (resource.id, resource.state, resource.subject) == ("", "", "")
    assert resource.touched_by == frozenset()
    assert Decision(False, "role").needs_human is False


# T2.11 ------------------------------------------------------------------------------------------

Case = dict[str, dict[str, Any]]
Switch = Callable[[Case], None]


def approve() -> Case:
    return {
        "p": {**APPROVER, "mfa": True},
        "a": {"action": "invoice.approve"},
        "r": {
            "kind": "invoice",
            "tenant": "t1",
            "state": "submitted",
            "touched_by": BY_CLERK,
        },
    }


def set_roles() -> Case:
    return {
        "p": {**ADMIN, "mfa": True},
        "a": {"action": "user.set_roles"},
        "r": {"kind": "user", "tenant": "t1", "subject": "u-t1-clerk"},
    }


def put(part: str, **values: Any) -> Switch:
    return lambda case: case[part].update(values)


def touched_by_caller(case: Case) -> None:
    case["r"]["touched_by"] = frozenset({case["p"]["user"], "u-t1-clerk"})


def subject_is_caller(case: Case) -> None:
    case["r"]["subject"] = case["p"]["user"]


TRUE: dict[str, list[Switch]] = {
    "unknown_action": [put("a", action="invoice.delete"), put("a", action="")],
    "missing_identity": [put("p", tenant=""), put("p", tenant="-"), put("r", tenant="")],
    "session_revoked": [put("p", session_ok=False)],
    "unknown_channel": [put("p", via="robot"), put("p", via=""), put("p", via="Human")],
    "other_tenant": [put("r", tenant="t2"), put("r", tenant="-"), put("r", tenant="T1")],
    "wrong_kind": [put("r", kind="vendor"), put("r", kind="")],
    "agent_scope": [
        put("p", via="agent"),
        put("p", via="agent", scopes=frozenset({"invoice.approve", "user.set_roles"})),
    ],
    "role": [put("p", roles=frozenset({"auditor"})), put("p", roles=frozenset())],
    "state": [put("r", state="draft"), put("r", state="")],
    "separation_of_duties": [touched_by_caller],
    "mfa_required": [put("p", mfa=False)],
    "self_role_change": [subject_is_caller],
}
IMPOSSIBLE = {
    # The channel is neither human nor agent, or it is agent.
    ("unknown_channel", "agent_scope"),
    # The only action with this refusal has no state and is not a money action.
    ("state", "self_role_change"),
    ("separation_of_duties", "self_role_change"),
    # An action that is not in the table has no money, step-up or self rule of its own; the second
    # condition is then the one it would have with the action of the base case, and still holds.
}
ONLY_SET_ROLES = {"self_role_change"}
PAIRS = [pair for pair in itertools.combinations(REFUSALS, 2) if pair not in IMPOSSIBLE]


def decide(case: Case) -> Decision:
    return authorize(Principal(**case["p"]), case["a"]["action"], Resource(**case["r"]))


def base(*names: str) -> Case:
    return set_roles() if ONLY_SET_ROLES & set(names) else approve()


def test_t2_11_base_cases_are_allowed() -> None:
    assert decide(approve()) == Decision(True, "ok", False)
    assert decide(set_roles()) == Decision(True, "ok", False)
    assert tuple(TRUE) == REFUSALS
    assert len(PAIRS) + len(IMPOSSIBLE) == 66


@pytest.mark.parametrize("name", REFUSALS)
def test_t2_11_each_refusal_alone(name: str) -> None:
    for switch in TRUE[name]:
        case = base(name)
        switch(case)
        assert decide(case) == Decision(False, name, False)


@pytest.mark.parametrize(("first", "second"), PAIRS)
def test_t2_11_the_earlier_reason_wins(first: str, second: str) -> None:
    for one, two in itertools.product(TRUE[first], TRUE[second]):
        # `missing_identity` and `other_tenant` both write the resource's tenant: order decides.
        for switches in ((one, two), (two, one)):
            case = base(first, second)
            for switch in switches:
                switch(case)
            if {first, second} == {"missing_identity", "other_tenant"} and case["r"]["tenant"]:
                case["p"]["tenant"] = case["p"]["tenant"] if case["p"]["tenant"] != "t1" else ""
            assert decide(case) == Decision(False, first, False)


def test_t2_11_an_empty_user_alone_is_a_missing_identity() -> None:
    # Not among the pairs: with an empty user, `touched_by` and the subject mean something else.
    for make in (approve, set_roles):
        case = make()
        case["p"]["user"] = ""
        assert decide(case).reason == "missing_identity"
