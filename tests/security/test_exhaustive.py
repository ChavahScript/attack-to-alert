"""T2.02: the whole finite universe of SPEC 7.6 against the second allow table."""

from __future__ import annotations

import itertools
from collections import Counter
from collections.abc import Iterator

import pytest

from tests.support import needs

needs("payables/authz.py")

from payables.authz import Principal, Resource, authorize  # noqa: E402
from tests.security.allow_table import NEEDS_HUMAN, TABLE, expected  # noqa: E402

ROLE_SETS = (
    frozenset[str](),
    frozenset({"clerk"}),
    frozenset({"approver"}),
    frozenset({"admin"}),
    frozenset({"auditor"}),
    frozenset({"clerk", "approver"}),
)
CHANNELS = (
    ("human", frozenset[str]()),
    ("agent", frozenset[str]()),
    ("agent", frozenset({"invoice.read", "vendor.propose_bank_change"})),
)
ACTIONS = (*TABLE, "invoice.delete", "")
KINDS = ("tenant", "invoice", "vendor", "bank_change", "file", "user")
STATES = ("", "draft", "submitted", "proposed")
TOUCHED = ((frozenset[str](), "u2"), (frozenset({"u1"}), "u1"))

REASONS = {
    "session_revoked": 48_384,
    "other_tenant": 24_192,
    "wrong_kind": 20_160,
    "unknown_action": 13_824,
    "agent_scope": 2_496,
    "role": 912,
    "ok": 480,
    "state": 120,
    "mfa_required": 12,
    "separation_of_duties": 8,
    "self_role_change": 4,
}
ALLOWED = {
    "invoice.search": 64,
    "invoice.create": 32,
    "invoice.read": 128,
    "invoice.edit": 8,
    "invoice.submit": 8,
    "invoice.approve": 2,
    "invoice.reject": 8,
    "vendor.read": 64,
    "vendor.propose_bank_change": 64,
    "vendor.approve_bank_change": 2,
    "file.link": 64,
    "user.set_roles": 4,
    "user.revoke_sessions": 16,
    "audit.read": 16,
}


def universe() -> Iterator[tuple[Principal, str, Resource]]:
    for roles, (via, scopes), mfa, session in itertools.product(
        ROLE_SETS, CHANNELS, (False, True), (False, True)
    ):
        person = Principal("u1", "t1", roles, via, scopes, mfa, session)
        for action, tenant, kind, state, (touched, subject) in itertools.product(
            ACTIONS, ("t1", "t2"), KINDS, STATES, TOUCHED
        ):
            yield person, action, Resource(kind, tenant, "x", state, touched, subject)


def test_t2_02_counts_of_the_second_table() -> None:
    """The second table alone gives the counts of SPEC 7.6."""
    reasons: Counter[str] = Counter()
    allowed: Counter[str] = Counter()
    human = 0
    for person, action, resource in universe():
        allow, reason, needs_human = expected(person, action, resource)
        reasons[reason] += 1
        allowed[action] += allow
        human += needs_human
    assert sum(reasons.values()) == 110_592
    assert reasons == REASONS
    assert {a: n for a, n in allowed.items() if n} == ALLOWED
    assert human == 32


def test_t2_02_no_mismatch() -> None:
    cases, mismatches = 0, []
    human = []
    for person, action, resource in universe():
        cases += 1
        found = authorize(person, action, resource)
        if tuple(found) != expected(person, action, resource):
            mismatches.append((person, action, resource, found))
        if found.needs_human:
            human.append(action)
    assert cases == 110_592
    assert len(mismatches) == 0, mismatches[:3]
    assert len(human) == 32
    assert set(human) == NEEDS_HUMAN


@pytest.mark.parametrize("scope", sorted(TABLE))
@pytest.mark.parametrize("roles", ROLE_SETS, ids=lambda r: "-".join(sorted(r)) or "none")
def test_t2_02_each_scope_alone(scope: str, roles: frozenset[str]) -> None:
    """Outside the universe: an agent with one scope, for every action, kind and state."""
    person = Principal("u1", "t1", roles, "agent", frozenset({scope}), True, True)
    for action, kind, state, (touched, subject) in itertools.product(
        ACTIONS, KINDS, STATES, TOUCHED
    ):
        resource = Resource(kind, "t1", "x", state, touched, subject)
        assert tuple(authorize(person, action, resource)) == expected(person, action, resource)


@pytest.mark.parametrize("state", ["approved", "rejected", "Draft", "draft ", "Submitted", "x"])
def test_t2_02_other_states(state: str) -> None:
    for action, kind in itertools.product(TABLE, KINDS):
        for roles in ROLE_SETS:
            person = Principal("u1", "t1", roles, mfa=True)
            resource = Resource(kind, "t1", "x", state, frozenset({"u2"}), "u2")
            assert tuple(authorize(person, action, resource)) == expected(person, action, resource)
