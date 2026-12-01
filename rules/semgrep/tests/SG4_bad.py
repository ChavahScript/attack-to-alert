# ruff: noqa
"""The tenant stays on the connection."""


def begin(conn, tenant):
    conn.execute("SELECT set_config('app.tenant', %s, false)", (tenant,))


def begin_for_the_session(conn):
    conn.execute("SET app.tenant = 't1'")
