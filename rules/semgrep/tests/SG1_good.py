# ruff: noqa
"""Routes that ask, and functions that are no routes."""


@router.get("/v1/things/{id}")
def read_thing(call, id):
    with call.transaction() as tx:
        resource, row = load(tx, id)
        check(call.principal, "thing.read", resource, tx)
        return row


@router.get("/v1/plain")
def plain(call):
    check(call.principal, "thing.read", None, None)
    return {}


@public.get("/healthz")
def healthz():
    return {"status": "ok"}


def helper(call):
    return call
