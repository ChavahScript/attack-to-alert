# ruff: noqa
"""The tenant helper."""


def search(call, q):
    with call.transaction() as tx:
        return tx.listing("invoice", "true", {"q": q}, "id")
