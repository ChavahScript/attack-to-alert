"""The second allow table (SPEC 7.6): a second writing of SPEC 7.2 and 7.3 as data and one function.

It shares nothing with the module it is compared with. What is not listed is a refusal.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

READERS = frozenset({"clerk", "approver", "auditor"})
CLERK, APPROVER = frozenset({"clerk"}), frozenset({"approver"})
ADMIN, AUDITOR = frozenset({"admin"}), frozenset({"auditor"})


@dataclass(frozen=True)
class Row:
    kind: str
    state: str | None  # None is any
    roles: frozenset[str]


TABLE: dict[str, Row] = {
    "invoice.search": Row("tenant", None, READERS),
    "invoice.create": Row("tenant", None, CLERK),
    "invoice.read": Row("invoice", None, READERS),
    "invoice.edit": Row("invoice", "draft", CLERK),
    "invoice.submit": Row("invoice", "draft", CLERK),
    "invoice.approve": Row("invoice", "submitted", APPROVER),
    "invoice.reject": Row("invoice", "submitted", APPROVER),
    "vendor.read": Row("vendor", None, READERS),
    "vendor.propose_bank_change": Row("vendor", None, CLERK),
    "vendor.approve_bank_change": Row("bank_change", "proposed", APPROVER),
    "file.link": Row("file", None, READERS),
    "user.set_roles": Row("user", None, ADMIN),
    "user.revoke_sessions": Row("user", None, ADMIN),
    "audit.read": Row("tenant", None, AUDITOR),
}
MONEY = frozenset({"invoice.approve", "vendor.approve_bank_change"})
STEP_UP = frozenset({"invoice.approve", "vendor.approve_bank_change", "user.set_roles"})
AGENT_MAX = frozenset({"vendor.read", "invoice.read", "vendor.propose_bank_change"})
NEEDS_HUMAN = frozenset({"vendor.propose_bank_change"})

# SPEC 5.5: method, path and action of the 14 routes.
ROUTES: dict[str, tuple[str, str]] = {
    "invoice.search": ("GET", "/v1/invoices"),
    "invoice.create": ("POST", "/v1/invoices"),
    "invoice.read": ("GET", "/v1/invoices/{id}"),
    "invoice.edit": ("PATCH", "/v1/invoices/{id}"),
    "invoice.submit": ("POST", "/v1/invoices/{id}/submit"),
    "invoice.approve": ("POST", "/v1/invoices/{id}/approve"),
    "invoice.reject": ("POST", "/v1/invoices/{id}/reject"),
    "vendor.read": ("GET", "/v1/vendors/{id}"),
    "vendor.propose_bank_change": ("POST", "/v1/vendors/{id}/bank-changes"),
    "vendor.approve_bank_change": ("POST", "/v1/bank-changes/{id}/approve"),
    "file.link": ("POST", "/v1/files/{id}/link"),
    "user.set_roles": ("PUT", "/v1/users/{id}/roles"),
    "user.revoke_sessions": ("POST", "/v1/users/{id}/revoke-sessions"),
    "audit.read": ("GET", "/v1/audit"),
}
REFUSALS = (
    "unknown_action",
    "missing_identity",
    "session_revoked",
    "unknown_channel",
    "other_tenant",
    "wrong_kind",
    "agent_scope",
    "role",
    "state",
    "separation_of_duties",
    "mfa_required",
    "self_role_change",
)


def expected(p: Any, action: str, r: Any) -> tuple[bool, str, bool]:
    """Allow, reason and needs_human for well-typed input."""
    refusal = _refusal(p, action, r)
    if refusal:
        return False, refusal, False
    return True, "ok", p.via == "agent" and action in NEEDS_HUMAN


def _refusal(p: Any, action: str, r: Any) -> str:
    row = TABLE.get(action)
    if row is None:
        return "unknown_action"
    money = action in MONEY
    for reason, holds in (
        ("missing_identity", p.user == "" or p.tenant in ("", "-") or r.tenant == ""),
        ("session_revoked", p.session_ok is False),
        ("unknown_channel", p.via != "human" and p.via != "agent"),
        ("other_tenant", p.tenant != r.tenant),
        ("wrong_kind", r.kind != row.kind),
        (
            "agent_scope",
            p.via == "agent" and (action not in AGENT_MAX or action not in p.scopes),
        ),
        ("role", p.roles.isdisjoint(row.roles)),
        ("state", row.state is not None and r.state != row.state),
        ("separation_of_duties", money and p.user in r.touched_by),
        ("mfa_required", action in STEP_UP and not p.mfa),
        # A subject that is missing is a refusal too (AP2); this is the only one that fits it.
        ("self_role_change", action == "user.set_roles" and r.subject in (p.user, "")),
    ):
        if holds:
            return reason
    return ""
