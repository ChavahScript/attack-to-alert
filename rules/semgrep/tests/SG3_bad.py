# ruff: noqa
"""Tokens that are not checked for whom they are."""

import jwt


def no_audience(token, key):
    return jwt.decode(token, key, algorithms=["ES256"], issuer="https://issuer.example/")


def no_algorithms(token, key):
    return jwt.decode(token, key, audience="api", issuer="https://issuer.example/")


def verify_by_hand(token, now, key, policy):
    head, body, mac = token.split(".")
    if not ES256.verify(f"{head}.{body}".encode(), key, mac):
        return "signature"
    claims = parse(body)
    for reason, holds in (
        ("issuer", claims["iss"] == policy.issuer),
        ("expired", claims["exp"] > now),
    ):
        if not holds:
            return reason
    return "accepted"
