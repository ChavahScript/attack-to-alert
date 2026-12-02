"""The checks of `tools/k8s_smoke.py` against the API in process, and against wrong answers.

The cluster run uses the same checks through HTTP. Here the suite must agree with the application
it will meet, and it must fail when an answer is wrong.
"""

from __future__ import annotations

from typing import Any

import pytest

from tests.support import Api
from tools.k8s_smoke import CHECKS, Mint, Transport, run_checks

pytestmark = pytest.mark.db


def in_process(api: Api, mfa_always: bool = False) -> tuple[Transport, Mint]:
    def send(method: str, path: str, authorization: str | None, body: Any) -> tuple[int, Any]:
        headers = {} if authorization is None else {"Authorization": authorization}
        answer = api.client.request(method, path, headers=headers, json=body)
        return answer.status_code, answer.json()

    def mint(sub: str, mfa: bool, audience: str) -> str:
        return api.token(sub, mfa or mfa_always, audience=audience)

    return send, mint


def test_every_check_passes_against_the_api(api: Api) -> None:
    results = run_checks(*in_process(api))
    assert [(r.id, r.passed, r.observed) for r in results if not r.passed] == []
    assert len(results) == len(CHECKS)


def test_a_missing_second_factor_is_noticed(api: Api) -> None:
    """A token that always carries the second factor lets the approval through: K09 fails alone."""
    results = run_checks(*in_process(api, mfa_always=True))
    assert [r.id for r in results if not r.passed] == ["K09"]
