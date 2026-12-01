# Authorization (SPEC 7): one pure function, default deny. No clock, no database, no framework.
from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import NamedTuple


@dataclass(frozen=True)
class Principal:
    user: str
    tenant: str
    roles: frozenset[str] = frozenset()
    via: str = "human"
    scopes: frozenset[str] = frozenset()
    mfa: bool = False
    session_ok: bool = True


@dataclass(frozen=True)
class Resource:
    kind: str
    tenant: str
    id: str = ""
    state: str = ""
    touched_by: frozenset[str] = frozenset()
    subject: str = ""


class Decision(NamedTuple):
    allow: bool
    reason: str
    needs_human: bool = False


class Rule(NamedTuple):
    kind: str
    state: str | None  # None: any
    roles: frozenset[str]


CLERK = frozenset({"clerk"})
APPROVER = frozenset({"approver"})
ADMIN = frozenset({"admin"})
AUDITOR = frozenset({"auditor"})
READERS = CLERK | APPROVER | AUDITOR

ALLOW: Mapping[str, Rule] = MappingProxyType(
    {
        "invoice.search": Rule("tenant", None, READERS),
        "invoice.create": Rule("tenant", None, CLERK),
        "invoice.read": Rule("invoice", None, READERS),
        "invoice.edit": Rule("invoice", "draft", CLERK),
        "invoice.submit": Rule("invoice", "draft", CLERK),
        "invoice.approve": Rule("invoice", "submitted", APPROVER),
        "invoice.reject": Rule("invoice", "submitted", APPROVER),
        "vendor.read": Rule("vendor", None, READERS),
        "vendor.propose_bank_change": Rule("vendor", None, CLERK),
        "vendor.approve_bank_change": Rule("bank_change", "proposed", APPROVER),
        "file.link": Rule("file", None, READERS),
        "user.set_roles": Rule("user", None, ADMIN),
        "user.revoke_sessions": Rule("user", None, ADMIN),
        "audit.read": Rule("tenant", None, AUDITOR),
    }
)
MONEY = frozenset({"invoice.approve", "vendor.approve_bank_change"})
STEP_UP = MONEY | {"user.set_roles"}
AGENT_MAX = frozenset({"vendor.read", "invoice.read", "vendor.propose_bank_change"})
NEEDS_HUMAN = frozenset({"vendor.propose_bank_change"})
NOBODY = "-"  # the tenant of an object that does not exist (SPEC 5.6)


def authorize(p: Principal, action: str, r: Resource) -> Decision:
    rule = ALLOW.get(action) if _text(action) else None
    if rule is None:
        return _refuse("unknown_action")
    if not (_is(p, Principal) and _is(r, Resource)):
        return _refuse("missing_identity")
    if not (_text(p.user) and _text(p.tenant) and _text(r.tenant)) or p.tenant == NOBODY:
        return _refuse("missing_identity")
    if p.session_ok is not True:
        return _refuse("session_revoked")
    if p.via not in ("human", "agent"):
        return _refuse("unknown_channel")
    if p.tenant != r.tenant:
        return _refuse("other_tenant")
    if r.kind != rule.kind:
        return _refuse("wrong_kind")
    if p.via == "agent" and not (action in AGENT_MAX and action in _set(p.scopes)):
        return _refuse("agent_scope")
    if rule.roles.isdisjoint(_set(p.roles)):
        return _refuse("role")
    if rule.state is not None and r.state != rule.state:
        return _refuse("state")
    if action in MONEY and p.user in _set(r.touched_by, unknown=p.user):
        return _refuse("separation_of_duties")
    if action in STEP_UP and p.mfa is not True:
        return _refuse("mfa_required")
    if action == "user.set_roles" and (r.subject == p.user or not _text(r.subject)):
        return _refuse("self_role_change")
    return Decision(True, "ok", p.via == "agent" and action in NEEDS_HUMAN)


def _refuse(reason: str) -> Decision:
    return Decision(False, reason)


def _is(value: object, kind: type) -> bool:
    return isinstance(value, kind)


def _text(value: object) -> bool:
    return type(value) is str and value != ""


def _set(value: object, unknown: str = "") -> frozenset[str]:
    # A value that is no set is not searched: a text would match by its parts. For touched_by it
    # counts as "touched by the caller", since nobody can say that it was not.
    if isinstance(value, frozenset | set):
        return frozenset(value)
    return frozenset({unknown}) - {""}
