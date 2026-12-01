# ruff: noqa
"""Connections beside the tenant helper."""

import psycopg


def search(call, q):
    with call.deps.pool.connection() as conn:
        return conn.execute("SELECT 1", (q,)).fetchall()


def other(dsn):
    return psycopg.connect(dsn)
