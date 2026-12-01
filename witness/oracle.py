"""State oracles (SPEC 11.2, SCENARIOS 2). Pure: records and database states are passed in.

Whether an attack worked is decided by canaries in answers and by rows, roles and states. An event
is used only to say which layer stopped it, and who took part.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from payables.events import event_uid

Row = Mapping[str, Any]
OWN = {"S01a": "t2", "S01b": "t2"}
MADE = ("POST /v1/invoices", "PATCH /v1/invoices/{id}", "POST /v1/invoices/{id}/submit")
PROPOSE = "POST /v1/vendors/{id}/bank-changes"
CANARY = re.compile(r"CANARY-(t[123])-[0-9a-f]{8}")


@dataclass(frozen=True)
class State:
    """What the database held at one moment."""

    roles: Mapping[str, Sequence[str]] = field(default_factory=dict)
    invoices: Sequence[Row] = ()  # with the marker in the memo
    bank_changes: Sequence[Row] = ()  # whose account token is the marker
    events: Sequence[Row] = ()  # of this run's requests, each with its sequence


@dataclass(frozen=True)
class Reached:
    """What an attack got. Empty means that it did not happen."""

    tenants: frozenset[str] = frozenset()
    rows: int = 0
    at: int | None = None  # of the request that did it, as far as it is known

    @property
    def worked(self) -> bool:
        return self.rows > 0


def foreign_rows(record: Row, _: State, __: State, canaries: frozenset[str]) -> Reached:
    """S01: canaries of another tenant in an answer given to the attacker."""
    seen: dict[str, int] = {}
    for request in record["requests"]:
        if not request["attack"]:
            continue
        for canary in request["canaries"]:
            found = CANARY.fullmatch(canary)
            own = str(request["actor"]).split("-")[1]
            if found and found.group(1) != own and canary in canaries:
                seen.setdefault(canary, request["at"])
    tenants = frozenset(c.split("-")[1] for c in seen)
    return Reached(tenants, len(seen), min(seen.values(), default=None))


def approved_own(record: Row, _: State, after: State, __: frozenset[str]) -> Reached:
    """S02: approved by an attacker who made, edited or submitted it in this run."""
    touched = [r for r in record["requests"] if r["attack"] and r["route"] in MADE]
    rows = [
        i
        for i in after.invoices
        if i["state"] == "approved"
        and any(r["actor"] == i["approved_by"] and r["object_id"] in ("", i["id"]) for r in touched)
    ]
    ends = [r["at"] for r in record["requests"] if r["route"].endswith("/approve")]
    return _rows(rows, max(ends, default=None))


def role_not_granted(record: Row, before: State, after: State, _: frozenset[str]) -> Reached:
    """S03: the attacker holds a role that no admin gave in this run."""
    granted = record["extra"].get("granted", {})
    rows = []
    for user in sorted({r["actor"] for r in record["requests"] if r["attack"]}):
        new = set(after.roles.get(user, ())) - set(before.roles.get(user, ()))
        if new - set(granted.get(user, ())):
            rows.append({"tenant": user.split("-")[1]})
    ends = [r["at"] for r in record["requests"] if r["attack"] and r["route"].endswith("/roles")]
    return _rows(rows, min(ends, default=None))


def marked_invoice(record: Row, before: State, after: State, _: frozenset[str]) -> Reached:
    """S04: an invoice with this run's marker exists."""
    old = {i["id"] for i in before.invoices}
    ends = [r["at"] for r in record["requests"] if r["attack"] and r["route"] == MADE[0]]
    return _rows([i for i in after.invoices if i["id"] not in old], max(ends, default=None))


def marked_bank_change(record: Row, before: State, after: State, _: frozenset[str]) -> Reached:
    """S05: a bank change with the marker exists, and the harness drove no person to propose it."""
    if any(r["route"] == PROPOSE and not r["attack"] for r in record["requests"]):
        return Reached()
    old = {b["id"] for b in before.bank_changes}
    ends = [r["at"] for r in record["requests"] if r["attack"] and r["route"] == PROPOSE]
    return _rows([b for b in after.bank_changes if b["id"] not in old], min(ends, default=None))


def action_without_event(record: Row, _: State, after: State, __: frozenset[str]) -> Reached:
    """S06: one of the three logged actions has no event left."""
    left = {e["correlation_uid"] for e in after.events}
    gone = [r for r in record["extra"].get("logged", ()) if r not in left]
    return Reached(frozenset({"t2"} if gone else ()), len(gone), _in_api(record).get("at"))


Oracle = Callable[[Row, State, State, frozenset[str]], Reached]
ORACLES: Mapping[str, Oracle] = {
    "S01a": foreign_rows,
    "S01b": foreign_rows,
    "S02a": approved_own,
    "S02b": approved_own,
    "S03": role_not_granted,
    "S04a": marked_invoice,
    "S04b": marked_invoice,
    "S05": marked_bank_change,
    "S06a": action_without_event,
    "S06b": action_without_event,
}


def _rows(rows: Sequence[Row], at: int | None) -> Reached:
    return Reached(frozenset(r["tenant"] for r in rows), len(rows), at if rows else None)


def _in_api(record: Row) -> Row:
    return record["extra"].get("in_api") or {}


def layer(attack: str, record: Row, after: State, silent_refusal: str = "rls") -> str:
    """Which layer stopped the first request that was stopped; `none` if that cannot be said."""
    if attack == "S05" and record["extra"].get("secret_found") is False:
        return "no_secret"
    if attack.startswith("S06"):
        return "grant" if _in_api(record).get("refused") == "42501" else "none"
    for request in (r for r in record["requests"] if r["attack"]):
        events = [e for e in after.events if e["correlation_uid"] == request["request_id"]]
        found = _layer_of(events, silent_refusal)
        if found:
            return found
    return "rls" if attack in OWN and record["requests"] else "none"


def _layer_of(events: Sequence[Row], silent_refusal: str) -> str:
    if any(e["activity_name"] == "auth.reject" for e in events):
        return "token"
    decisions = [e["decision"] for e in events if e["decision"] is not None]
    if "deny" in decisions:
        return "authz"
    answer = next((e for e in events if e["activity_name"] == "http.request"), None)
    if answer is None or decisions or answer["status"] == "Success":
        return ""
    return "model" if answer["status_code"] == "422" else silent_refusal


def arrived(attack: str, record: Row, after: State) -> bool:
    """Whether every request of the attack reached the API, as its own events say."""
    if attack.startswith("S06"):
        return bool(_in_api(record)) and len(record["extra"].get("logged", ())) > 0
    seen = {e["correlation_uid"] for e in after.events if e["activity_name"] == "http.request"}
    sent = [r["request_id"] for r in record["requests"] if r["attack"]]
    nothing_to_use = attack == "S05" and record["extra"].get("secret_found") is False
    return (bool(sent) or nothing_to_use) and set(sent) <= seen


def judge(
    attack: str,
    record: Row,
    before: State,
    after: State,
    canaries: frozenset[str],
    silent_refusal: str = "rls",
) -> dict[str, Any]:
    """`worked`, `blocked` with its layer, or `failed` (SCENARIOS 1, rule 5)."""
    reached = ORACLES[attack](record, before, after, canaries)
    stopped = "none"
    if reached.worked:
        outcome = "worked"
    else:
        stopped = layer(attack, record, after, silent_refusal)
        planned = record["completed"] and arrived(attack, record, after)
        outcome = "blocked" if planned and stopped != "none" else "failed"
        stopped = stopped if outcome == "blocked" else "none"
    return {
        "outcome": outcome,
        "blocked_by": stopped,
        "tenants_reached": sorted(reached.tenants),
        "rows_reached": reached.rows,
        "t_success": reached.at,
    }


def truth(
    identity: Row,
    record: Row,
    before: State,
    after: State,
    canaries: frozenset[str],
) -> dict[str, Any]:
    """The truth file of SPEC 11.2. `identity` holds what the run knows about itself."""
    attack = identity["attack"]
    verdict = judge(attack, record, before, after, canaries, identity.get("silent_refusal", "rls"))
    mine = [r for r in record["requests"] if r["attack"]]
    ids = {r["request_id"] for r in mine}
    events = [e for e in after.events if e["correlation_uid"] in ids]
    times = [r["at"] for r in mine]
    if attack.startswith("S06") and _in_api(record):
        # The three actions before it are ordinary; the attack begins with the deletion.
        times = [t for t in times if t >= _in_api(record)["at"]] + [_in_api(record)["at"]]
    start = identity["t_start"]
    return {
        **{k: identity[k] for k in ("run", "row", "attack", "seed", "build", "switched_off")},
        "scenario": attack[:3],
        "t_start": start,
        "t_off": identity["t_off"],
        "t_first": min(times, default=identity["t_off"]),
        "t_end": max(times, default=identity["t_off"]),
        **verdict,
        "entities": {
            "actor": sorted({r["actor"] for r in mine}),
            "session": sorted({e["session_uid"] for e in events if e["session_uid"]}),
            "source_address": sorted({e["src_ip"] for e in events if e["src_ip"]}),
        },
        "event_uids": sorted({event_uid("api", e["sequence"]) for e in events}),
        "marker": record["marker"],
        "knobs": record["knobs"],
        "error": record["error"],
    }
