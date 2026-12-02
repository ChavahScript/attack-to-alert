"""Markers, Hypothesis profiles and the order in which a test gets its marker.

Every test carries exactly one of `unit`, `db`, `lab` and `k8s` (TESTING 1). A test that names none
is `unit`; so a test that needs Docker and forgot to say so fails in the job without Docker.
"""

from __future__ import annotations

import secrets
from collections.abc import Iterator
from pathlib import Path

import pytest
from hypothesis import HealthCheck, settings

from tests.support import Api, TestDatabase, running_api

KINDS = ("unit", "db", "lab", "k8s")

_common = {
    "deadline": None,
    "suppress_health_check": [HealthCheck.too_slow, HealthCheck.data_too_large],
}
settings.register_profile("dev", max_examples=200, **_common)
settings.register_profile("ci", max_examples=1_000, derandomize=True, **_common)
settings.register_profile("nightly", max_examples=5_000, **_common)
settings.load_profile("dev")


def pytest_collection_modifyitems(items: list[pytest.Item]) -> None:
    for item in items:
        kinds = [k for k in KINDS if item.get_closest_marker(k)]
        if not kinds:
            item.add_marker(pytest.mark.unit)
        elif len(kinds) > 1:
            raise pytest.UsageError(f"{item.nodeid} carries more than one of {KINDS}: {kinds}")


@pytest.fixture(scope="session")
def cluster() -> tuple[str, dict[str, str]]:
    """The server that database tests use: `make dev-up`, or `A2A_ADMIN_DSN` (throwaway, CI)."""
    from migrations.apply import open_cluster

    found = open_cluster()
    if found is None:
        pytest.fail("no database: make dev-up, or set A2A_ADMIN_DSN", pytrace=False)
    return found


@pytest.fixture(scope="session")
def template(cluster: tuple[str, dict[str, str]]) -> Iterator[str]:
    """A seeded database that is copied for each test that writes."""
    import psycopg

    from migrations.apply import create_database, drop_database
    from payables.seed import make_seed, to_sql

    name = f"a2a_template_{secrets.token_hex(6)}"
    dsn = create_database(cluster[0], name)
    with psycopg.connect(dsn, autocommit=True) as conn:
        conn.execute(to_sql(make_seed(1)).encode())
    yield name
    drop_database(cluster[0], name)


@pytest.fixture
def database(cluster: tuple[str, dict[str, str]], template: str) -> Iterator[TestDatabase]:
    """A seeded database of its own for one test: seed 1, schema of `migrations/`."""
    from psycopg.conninfo import make_conninfo

    from migrations.apply import copy_database, drop_database

    name = f"a2a_test_{secrets.token_hex(6)}"
    copy_database(cluster[0], template, name)
    yield TestDatabase(make_conninfo(cluster[0], dbname=name), cluster[1])
    drop_database(cluster[0], name)


@pytest.fixture
def api(database: TestDatabase, tmp_path: Path) -> Iterator[Api]:
    """The API in process on a database of its own. Nothing listens."""
    with running_api(database, tmp_path) as running:
        yield running
