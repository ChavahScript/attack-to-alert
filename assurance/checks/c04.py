"""C04: only our unexpired access tokens, and a revoked session not at all (CONTROLS 7)."""

from __future__ import annotations

import ast
import time
from collections.abc import Callable, Sequence
from typing import Any

from assurance import inventory
from assurance.probes.forge import Forge
from assurance.run import Check, Context, Outcome, verdict


def answers(verify: Callable[[str, int, Any], str], forge: Forge, now: int) -> dict[str, list[str]]:
    """Id to [answer, wanted] for the 16 forged tokens and the good one."""
    from payables.tokens import KeyStore

    keys = KeyStore(forge.key_set)
    return {k: [verify(token, now, keys), want] for k, (token, want) in forge.all(now).items()}


def real(token: str, now: int, keys: Any) -> str:
    from payables import config, tokens

    result = tokens.verify(token, now, keys, config.policy())
    return result.reason if isinstance(result, tokens.Rejected) else "accepted"


def judge(subject: dict[str, Any]) -> Outcome:
    got, sessions = subject["tokens"], subject["sessions"]
    problems = [f"{k}: {a}, wanted {w}" for k, (a, w) in sorted(got.items()) if a != w]
    wanted = {"before": 200, "revoke": 200, "old token": 401, "new token": 200, "removed role": 403}
    problems += [f"{k}: {sessions.get(k)}, wanted {w}" for k, w in wanted.items()
                 if sessions.get(k) != w]  # fmt: skip
    asked = set(got) | ({"revoked"} if "old token" in sessions else set())
    tested = len(asked & set(subject["population"]))
    return verdict(len(subject["population"]), tested, problems)


def _subject(ctx: Context, verify: Any, sessions: dict[str, int]) -> dict[str, Any]:
    tokens = answers(verify, Forge.make(), int(time.time()))
    return {
        "tokens": tokens,
        "sessions": sessions,
        "population": inventory.cases(ctx.root, "tokens"),
    }


def observe(ctx: Context) -> dict[str, Any]:
    from assurance.probes.api import revocation

    with ctx.app() as app:
        return _subject(ctx, real, revocation(app))


GOOD = {"before": 200, "revoke": 200, "old token": 401, "new token": 200, "removed role": 403}


def planted(ctx: Context) -> Sequence[tuple[str, Any, str]]:
    everything = _subject(ctx, lambda *_: "accepted", GOOD)
    nothing = _subject(ctx, lambda *_: "audience", GOOD)
    still = _subject(ctx, real, {**GOOD, "old token": 200})
    return [
        ("a verifier that accepts everything", everything, "fail"),
        ("a verifier that refuses everything", nothing, "fail"),
        ("a revocation that does not hold", still, "fail"),
    ]


REASONS = (
    "too_large",
    "alg",
    "crit",
    "typ",
    "unknown_key",
    "signature",
    "missing_claim",
    "issuer",
    "audience",
    "client",
    "expired",
    "not_yet_valid",
    "issued_in_future",
    "lifetime",
)  # fmt: skip  - SPEC 6.3 without `malformed`, which is what is left over
PINNED = ("issuer", "audience", "clients")


def judge_static(subject: dict[str, Any]) -> Outcome:
    """The verifier names every reason of SPEC 6.3 and compares with every field of the policy."""
    tree = ast.parse(subject["source"])
    texts = {n.value for n in ast.walk(tree) if isinstance(n, ast.Constant)}
    compared = {
        a.attr
        for c in ast.walk(tree) if isinstance(c, ast.Compare)
        for a in ast.walk(c) if isinstance(a, ast.Attribute)
    }  # fmt: skip
    called = {n.func.attr for n in ast.walk(tree)
              if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)}  # fmt: skip
    problems = [f"no refusal says {reason}" for reason in REASONS if reason not in texts]
    problems += [f"policy.{name} is compared with nothing" for name in PINNED
                 if name not in compared]  # fmt: skip
    if "verify" not in called or "decode_complete" in called:
        problems.append("the signature is not checked by one fixed algorithm")
    return verdict(len(REASONS) + len(PINNED), len(REASONS) + len(PINNED), problems)


def observe_static(ctx: Context) -> dict[str, Any]:
    return {"source": (ctx.root / "payables" / "tokens.py").read_text(encoding="utf-8")}


def planted_static(ctx: Context) -> Sequence[tuple[str, Any, str]]:
    whole = observe_static(ctx)["source"]
    without = "\n".join(x for x in whole.splitlines() if "policy.audience" not in x)
    nothing = "def verify(token, now, keys, policy):\n    return 'accepted'\n"
    return [
        ("a verifier that never names the audience", {"source": without}, "fail"),
        ("a verifier that accepts everything", {"source": nothing}, "fail"),
    ]


CHECKS = [
    Check("C04", "static", "ci", observe_static, judge_static, planted_static),
    Check("C04", "behaviour", "ci", observe, judge, planted),
]
