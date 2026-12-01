"""The lab challenge (SPEC 3.5): proof that an address belongs to the lab that holds the key."""

from __future__ import annotations

import hashlib
import hmac
import re

_NONCE = re.compile(r"[0-9a-f]{32}", re.ASCII)


def valid_nonce(nonce: str) -> bool:
    return _NONCE.fullmatch(nonce) is not None


def challenge_answer(lab_key: bytes, nonce: str) -> str:
    text = f"a2a-lab-v1|{nonce}"
    return hmac.new(lab_key, text.encode("ascii"), hashlib.sha256).hexdigest()
