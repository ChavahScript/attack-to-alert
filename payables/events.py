"""The event envelope, its canonical form and the hash chain (SPEC 9.1 to 9.3).

Pure: no clock, files, network or database. Shared by every source and by the collector, so that
producer and reader cannot disagree about a byte.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from collections.abc import Iterable, Mapping
from typing import Any

Event = dict[str, Any]

GENESIS = bytes(32)
NO_TENANT = "-"
MAX_EVENT_BYTES = 16 * 1024
SOURCES = ("api", "idp", "respond", "collector")

API_ACTIVITY, HTTP_ACTIVITY, AUTHENTICATION, LIFECYCLE = 6003, 4002, 3002, 6002

ACTIONS = (
    "invoice.search",
    "invoice.create",
    "invoice.read",
    "invoice.edit",
    "invoice.submit",
    "invoice.approve",
    "invoice.reject",
    "vendor.read",
    "vendor.propose_bank_change",
    "vendor.approve_bank_change",
    "file.link",
    "user.set_roles",
    "user.revoke_sessions",
    "audit.read",
)

CLASS_OF: Mapping[str, int] = {
    **dict.fromkeys(ACTIONS, API_ACTIVITY),
    "http.request": HTTP_ACTIVITY,
    "auth.accept": AUTHENTICATION,
    "auth.reject": AUTHENTICATION,
    "session.revoked": AUTHENTICATION,
    "link.use": API_ACTIVITY,
    "heartbeat": LIFECYCLE,
    "source.start": LIFECYCLE,
    "source.stop": LIFECYCLE,
    "collector.gap": LIFECYCLE,
    "chain.broken": LIFECYCLE,
    "chain.truncated": LIFECYCLE,
    "respond.proposed": API_ACTIVITY,
    "respond.approved": API_ACTIVITY,
    "respond.done": API_ACTIVITY,
    "respond.failed": API_ACTIVITY,
}

# The 22 keys a source writes. The collector adds `uid` and `logged_time`, which makes 24.
_STORED: Mapping[str, Any] = {
    "log_name": "",
    "sequence": 0,
    "time": 0,
    "class_uid": 0,
    "activity_name": "",
    "status": "Success",
    "status_code": "",
    "status_detail": "",
    "decision": None,
    "actor_uid": "",
    "actor_type": "Unknown",
    "actor_roles": [],
    "actor_tenant_uid": NO_TENANT,
    "session_uid": "",
    "src_ip": "",
    "client": "",
    "resource_type": "",
    "resource_uid": "",
    "resource_tenant_uid": NO_TENANT,
    "count": 0,
    "correlation_uid": "",
    "unmapped": {},
}
STORED_KEYS = frozenset(_STORED)
KEYS = STORED_KEYS | {"uid", "logged_time"}
_OUTSIDE_CHAIN = frozenset({"uid", "logged_time"})

_TEXT = (
    "log_name",
    "activity_name",
    "status",
    "status_code",
    "status_detail",
    "actor_uid",
    "actor_type",
    "actor_tenant_uid",
    "session_uid",
    "src_ip",
    "client",
    "resource_type",
    "resource_uid",
    "resource_tenant_uid",
    "correlation_uid",
)
_INTEGER = ("sequence", "time", "logged_time", "class_uid", "count")


def canonical(value: Any) -> bytes:
    """JSON with sorted keys, no spaces, UTF-8, integers only (SPEC 9.3)."""
    _refuse_floats(value)
    text = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return text.encode("utf-8")


def _refuse_floats(value: Any) -> None:
    if isinstance(value, float):
        raise TypeError("the canonical form holds integers only")
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise TypeError("the canonical form holds text keys only")
            _refuse_floats(item)
    elif isinstance(value, list | tuple):
        for item in value:
            _refuse_floats(item)


def chain_bytes(event: Mapping[str, Any]) -> bytes:
    """The canonical bytes that enter the chain: the event without `uid` and `logged_time`."""
    return canonical({k: v for k, v in event.items() if k not in _OUTSIDE_CHAIN})


def chain_hash(previous: bytes, event_bytes: bytes) -> bytes:
    return hashlib.sha256(previous + event_bytes).digest()


def event_uid(log_name: str, sequence: int) -> str:
    return hashlib.sha256(f"{log_name}|{sequence}".encode()).digest()[:16].hex()


def session_uid(key: bytes, jti: str) -> str:
    return _keyed(key, f"session|{jti}")


def client_uid(key: bytes, user_agent: str) -> str:
    return _keyed(key, f"client|{user_agent}")


def _keyed(key: bytes, text: str) -> str:
    return hmac.new(key, text.encode("utf-8", "surrogateescape"), hashlib.sha256).hexdigest()[:12]


def make_event(activity_name: str, **fields: Any) -> Event:
    """An event with every stored key, defaults included. `sequence` is set when it is appended."""
    unknown = fields.keys() - STORED_KEYS
    if unknown:
        raise TypeError(f"unknown event keys: {sorted(unknown)}")
    event = {**_STORED, "actor_roles": [], "unmapped": {}}
    event.update(fields)
    event["activity_name"] = activity_name
    event["class_uid"] = CLASS_OF[activity_name]
    return event


def problems(event: Any) -> list[str]:
    """Why a 24-key event does not fit the envelope. An empty list means that it fits."""
    if not isinstance(event, dict):
        return ["not an object"]
    found = [f"unknown key {k}" for k in sorted(event.keys() - KEYS)]
    found += [f"missing key {k}" for k in sorted(KEYS - event.keys())]
    if found:
        return found
    found += [f"{k} is not text" for k in _TEXT if not isinstance(event[k], str)]
    found += [f"{k} is not an integer" for k in _INTEGER if type(event[k]) is not int]
    if not _is_hex(event["uid"], 32):
        found.append("uid is not 32 hex characters")
    found += [
        f"{k} is not 12 hex" for k in ("session_uid", "client") if not _hex_or_empty(event[k])
    ]
    if not isinstance(event["actor_roles"], list) or not all(
        isinstance(r, str) for r in event["actor_roles"]
    ):
        found.append("actor_roles is not a list of text")
    if not isinstance(event["unmapped"], dict):
        found.append("unmapped is not an object")
    if found:
        return found
    if event["decision"] not in ("allow", "deny", None):
        found.append("decision is none of allow, deny, null")
    if event["status"] not in ("Success", "Failure"):
        found.append("status is neither Success nor Failure")
    if event["actor_type"] not in ("User", "Agent", "Service", "Unknown"):
        found.append("actor_type is unknown")
    if event["activity_name"] not in CLASS_OF:
        found.append(f"unknown activity_name {event['activity_name'][:100]}")
    elif event["class_uid"] != CLASS_OF[event["activity_name"]]:
        found.append("class_uid does not fit activity_name")
    if event["log_name"] not in SOURCES:
        found.append("log_name is unknown")
    try:
        if len(canonical(event)) > MAX_EVENT_BYTES:
            found.append("longer than 16 KB")
    except (TypeError, UnicodeEncodeError) as error:
        found.append(str(error))
    return found


def _is_hex(value: Any, length: int) -> bool:
    return isinstance(value, str) and len(value) == length and set(value) <= set("0123456789abcdef")


def _hex_or_empty(value: Any) -> bool:
    return value == "" or _is_hex(value, 12)


def joined_tenants(tenants: Iterable[str], default: str) -> str:
    """The owner field of a list: the sorted tenants of the rows returned (SPEC 5.6)."""
    return ",".join(sorted(set(tenants))) or default
