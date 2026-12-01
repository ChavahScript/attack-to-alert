"""V1 containment: revoke the sessions of one user, after a typed approval (SPEC 13.1).

    python -m respond.contain --alert R08-000001 --approver u-t1-admin

Prints the plan and asks for the code. Without a valid code nothing is written but `respond.proposed`
and `respond.failed`, and a check that cannot run is a refusal.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import secrets
import sys
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import psycopg

from payables import config
from payables.sessions import recent_sessions, revoke_sessions, valid_after
from payables.spool import Spool

DONE, FAILED, WRONG_ARGUMENTS, INVALID_INPUT, UNREACHABLE = 0, 1, 2, 65, 69


@dataclass(frozen=True)
class Plan:
    """What would be done. `id` is what the approval code is made for."""

    id: str
    alert_id: str
    tenant: str
    user: str
    sessions: tuple[str, ...]

    def text(self) -> str:
        return "\n".join(
            (
                f"plan     {self.id} for alert {self.alert_id}",
                f"user     {self.user} of {self.tenant}",
                f"sessions {', '.join(s for s in self.sessions if s) or 'none seen in 900 s'}",
                "effect   every token of this user issued until now is refused",
                "undo     none: the user asks the issuer for a new token and goes on",
            )
        )


class CannotPlan(Exception):
    """The alert does not name exactly one user."""


def approval_code(lab_key: bytes, plan_id: str) -> str:
    text = f"approve|{plan_id}".encode("ascii")
    return hmac.new(lab_key, text, hashlib.sha256).hexdigest()[:6]


def approved(lab_key: bytes | None, plan_id: str, code: str) -> bool:
    """False on anything but the right code; also when there is no key to check it with."""
    if lab_key is None or len(lab_key) < 16 or not code.isascii():
        return False
    return hmac.compare_digest(approval_code(lab_key, plan_id), code.strip().lower())


class Containment:
    def __init__(
        self,
        dsn: str,
        spool: Spool,
        lab_key: Callable[[], bytes | None],
        clock: Callable[[], int],
    ) -> None:
        self._dsn = dsn
        self._spool = spool
        self._lab_key = lab_key
        self._clock = clock  # milliseconds

    def propose(self, alert: Mapping[str, Any]) -> Plan:
        """Read the alert, find its user and sessions, and write `respond.proposed`."""
        with psycopg.connect(self._dsn, connect_timeout=5) as conn:
            tenant, user = _user_of(conn, alert)
            sessions = tuple(recent_sessions(conn, tenant, user, self._now()))
        plan = Plan(secrets.token_hex(8), str(alert["alert_id"]), tenant, user, sessions)
        self._write("respond.proposed", plan)
        return plan

    def apply(self, plan: Plan, code: str, approver: str) -> bool:
        """Carry the plan out if the code is right. True if it was carried out and verified."""
        try:
            allowed = approved(self._lab_key(), plan.id, code)
        except Exception:
            allowed = False
        if not allowed:
            self._write("respond.failed", plan, status="Failure")
            return False
        self._write("respond.approved", plan, actor=approver)
        try:
            sessions = self._revoke(plan.tenant, plan.user)
        except psycopg.Error:
            sessions = None
        if sessions is None:
            self._write("respond.failed", plan, actor=approver, status="Failure")
            return False
        for uid in sessions:
            self._write("session.revoked", plan, actor=approver, session_uid=uid)
        self._write("respond.done", plan, actor=approver)
        return True

    def _revoke(self, tenant: str, user: str) -> list[str] | None:
        """Revoke and look again. None if the stored value does not refuse what is out now."""
        now = self._now()
        with psycopg.connect(self._dsn, connect_timeout=5) as conn:
            sessions = recent_sessions(conn, tenant, user, now)
            if not revoke_sessions(conn, tenant, user, now):
                return None
            conn.commit()
            row = conn.execute(
                "SELECT sessions_valid_after FROM app_user WHERE tenant = %s AND id = %s",
                (tenant, user),
            ).fetchone()
        return sessions if row is not None and row[0] >= valid_after(now) else None

    def _now(self) -> int:
        return self._clock() // 1000

    def _write(self, name: str, plan: Plan, actor: str = "", **fields: Any) -> None:
        self._spool.append(
            name,
            actor_uid=actor,
            actor_type="User" if actor else "Service",
            actor_tenant_uid=plan.tenant,
            resource_type="user",
            resource_uid=plan.user,
            resource_tenant_uid=plan.tenant,
            correlation_uid=plan.id,
            **fields,
        )


def _user_of(conn: psycopg.Connection[Any], alert: Mapping[str, Any]) -> tuple[str, str]:
    """Tenant and id of the one user an alert names, by its actor or else by its session."""
    entities = alert.get("entities")
    if not isinstance(entities, Mapping):
        raise CannotPlan("the alert has no entities")
    actor, session = _one(entities.get("actor")), _one(entities.get("session"))
    if actor:
        query, value = "SELECT tenant, id FROM app_user WHERE id = %s", actor
    elif session:
        query = "SELECT DISTINCT tenant, user_id FROM session_seen WHERE session_uid = %s"
        value = session
    else:
        raise CannotPlan("the alert names no actor and no session")
    rows = conn.execute(query, (value,)).fetchall()
    if len(rows) != 1:
        raise CannotPlan(f"the alert names {len(rows)} users")
    return rows[0][0], rows[0][1]


def _one(value: Any) -> str:
    if isinstance(value, list):
        value = value[0] if len(value) == 1 else ""
    return value if isinstance(value, str) else ""


def find_alert(path: Path, alert_id: str) -> dict[str, Any] | None:
    """The newest record of an alert in the engine's output."""
    found = None
    for line in path.read_text(encoding="utf-8").splitlines():
        record = json.loads(line)
        if record.get("alert_id") == alert_id:
            found = record
    return found


def containment() -> Containment:
    return Containment(
        config.database_dsn("payables_respond"),
        Spool(config.RUN / "spool" / "respond.jsonl", "respond", config.clock_ms),
        lambda: config.optional_key(config.LAB_KEY),
        config.clock_ms,
    )


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m respond.contain")
    parser.add_argument("--alert", required=True, help="alert id, for example R08-000001")
    parser.add_argument("--approver", required=True, help="who types the code")
    parser.add_argument("--alerts", type=Path, default=config.RUN / "alerts" / "alerts.jsonl")
    args = parser.parse_args(argv)
    try:
        alert = find_alert(args.alerts, args.alert)
    except (OSError, ValueError):
        alert = None
    if alert is None:
        print(f"no alert {args.alert} in {args.alerts}", file=sys.stderr)
        return INVALID_INPUT
    work = containment()
    try:
        plan = work.propose(alert)
    except CannotPlan as error:
        print(str(error), file=sys.stderr)
        return INVALID_INPUT
    except psycopg.OperationalError:
        print("the database cannot be reached", file=sys.stderr)
        return UNREACHABLE
    print(plan.text(), flush=True)
    code = input("code     ")
    if not work.apply(plan, code, args.approver):
        print("nothing was changed", file=sys.stderr)
        return FAILED
    print("done: the next request of every session listed is refused")
    return DONE


if __name__ == "__main__":
    sys.exit(main())
