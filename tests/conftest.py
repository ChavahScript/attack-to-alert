"""Markers, Hypothesis profiles and the order in which a test gets its marker.

Every test carries exactly one of `unit`, `db` and `lab` (TESTING 1). A test that names none is
`unit`; so a test that needs Docker and forgot to say so fails in the job without Docker.
"""

from __future__ import annotations

import pytest
from hypothesis import HealthCheck, settings

KINDS = ("unit", "db", "lab")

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
