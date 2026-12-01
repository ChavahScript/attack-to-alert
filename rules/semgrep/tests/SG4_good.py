# ruff: noqa
"""The tenant is gone after the transaction."""


def begin(conn, tenant):
    conn.execute("SELECT set_config('app.tenant', %s, true)", (tenant,))
