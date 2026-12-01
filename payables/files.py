"""Signed file links (SPEC 6.7). Pure: the time is passed in."""

from __future__ import annotations

import hashlib
import hmac
from collections.abc import Mapping

LINK_LIFE = 300


def link_mac(key: bytes, kid: str, tenant: str, user: str, file: str, exp: int) -> str:
    text = f"v1|{kid}|{tenant}|{user}|{file}|{exp}"
    return hmac.new(key, text.encode("ascii"), hashlib.sha256).hexdigest()


def link_valid(
    keys: Mapping[str, bytes],
    now: int,
    *,
    kid: str,
    tenant: str,
    user: str,
    file: str,
    exp: str,
    mac: str,
) -> bool:
    """Whether the link was issued here and has not ended. Never raises on any text."""
    key = keys.get(kid)
    fields = (kid, tenant, user, file, exp, mac)
    if key is None or not all(f.isascii() and "|" not in f for f in fields):
        return False
    if not exp.isdigit() or len(exp) > 12 or str(int(exp)) != exp:
        return False
    ends = int(exp)
    if not (now < ends <= now + LINK_LIFE):
        return False
    return hmac.compare_digest(link_mac(key, kid, tenant, user, file, ends), mac)
