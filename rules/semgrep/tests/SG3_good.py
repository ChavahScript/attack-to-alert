# ruff: noqa
"""Tokens that are."""

import jwt


def pinned(token, key):
    return jwt.decode(
        token, key, algorithms=["ES256"], audience="api", issuer="https://issuer.example/"
    )


def verify_by_hand(token, now, key, policy):
    head, body, mac = token.split(".")
    if not ES256.verify(f"{head}.{body}".encode(), key, mac):
        return "signature"
    claims = parse(body)
    audience = claims["aud"]
    for reason, holds in (
        ("issuer", claims["iss"] == policy.issuer),
        ("audience", policy.audience in audience),
        ("expired", claims["exp"] > now),
    ):
        if not holds:
            return reason
    return "accepted"
