"""T1.25: Schemathesis in process, with the tokens of three roles (TESTING 3)."""

from __future__ import annotations

from collections import Counter
from typing import Any

import pytest
import schemathesis
from hypothesis import HealthCheck, Phase, given, settings
from hypothesis import strategies as st
from hypothesis.errors import Unsatisfiable
from schemathesis import GenerationMode

from tests.security.world import Objects
from tests.support import Api, TestDatabase, needs

needs("payables/app.py", "payables/authz.py")

pytestmark = [pytest.mark.db, pytest.mark.needs_authz, pytest.mark.slow]
ROLES = ("clerk", "approver", "admin")
CASES = 2000
FOREIGN = ("CANARY-t2-", "CANARY-t3-", "u-t2-", "u-t3-")


def operations(api: Api) -> list[Any]:
    schema = schemathesis.openapi.from_dict(api.app.openapi())
    return [found.ok() for found in schema.get_all_operations()]


@pytest.mark.filterwarnings("ignore")
def test_t1_25_two_thousand_cases(
    request: pytest.FixtureRequest, api: Api, database: TestDatabase
) -> None:
    if "slow" not in request.config.getoption("markexpr"):
        pytest.skip("nightly: pytest -m slow")
    mine, theirs = Objects(database, "t1"), Objects(database, "t2")
    found = operations(api)
    assert len(found) == 16
    known = [mine.draft, mine.submitted, mine.vendor, mine.file, mine.change, "u-t1-dual"]
    known += [theirs.draft, theirs.vendor, theirs.file, theirs.change, "u-t2-clerk"]
    each = 80  # operations that take no input give fewer
    seen: Counter[int] = Counter()
    faults: list[str] = []

    def send(case: Any, role: str, target: str | None) -> None:
        if target is not None and "id" in (case.path_parameters or {}):
            case.path_parameters["id"] = target
        values = case.as_transport_kwargs(base_url="http://testserver")
        values["headers"] = {
            k: v
            for k, v in dict(values.get("headers") or {}).items()
            if k.lower() in ("content-type", "accept")
        }
        if not all(v.isascii() for v in values["headers"].values()):
            return
        token = api.token(f"u-t1-{role}")
        values["headers"]["Authorization"] = f"Bearer {token}"
        for unused in ("cookies", "auth", "timeout", "verify"):
            values.pop(unused, None)
        if "data" in values:
            data = values.pop("data")
            values["content"] = data if isinstance(data, bytes | str) else bytes(data or b"")
        method, url = values.pop("method"), values.pop("url")
        answer = api.client.request(method, url, **values)
        seen[answer.status_code] += 1
        documented = case.operation.definition.raw["responses"]
        place = f"{method} {case.operation.path} as {role}: {answer.status_code}"
        if answer.status_code >= 500:
            faults.append(place)
        elif str(answer.status_code) not in documented:
            faults.append(f"{place} is not documented")
        faults.extend(f"{place} shows {mark}" for mark in FOREIGN if mark in answer.text)

    for operation in found:
        for mode in (GenerationMode.POSITIVE, GenerationMode.NEGATIVE):
            try:
                cases = operation.as_strategy(generation_mode=mode)
                _run(cases, known, each, send)
            except Unsatisfiable:
                continue
    assert faults == [], Counter(faults).most_common(10)
    assert sum(seen.values()) >= CASES, seen
    assert seen[200] > 0
    assert seen[422] > 0
    assert seen[404] > 0


def _run(cases: Any, known: list[str], each: int, send: Any) -> None:
    @settings(
        max_examples=each,
        deadline=None,
        database=None,
        derandomize=True,
        phases=[Phase.generate],
        suppress_health_check=list(HealthCheck),
    )
    @given(cases, st.sampled_from(ROLES), st.one_of(st.none(), st.sampled_from(known)))
    def inner(case: Any, role: str, target: str | None) -> None:
        send(case, role, target)

    inner()
