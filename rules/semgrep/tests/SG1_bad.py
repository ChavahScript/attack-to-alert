# ruff: noqa
"""Routes that answer without asking."""


@router.get("/v1/things/{id}")
def read_thing(call, id):
    with call.transaction() as tx:
        return tx.load("thing", id)


@router.post("/v1/things", response_model=None)
def create_thing(call, body):
    return {"id": body.name}
