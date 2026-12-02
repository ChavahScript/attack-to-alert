"""The suite of `tools/k8s_smoke.py` as a program: real tests named, wrong answers fail."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from tools.k8s_smoke import CHECKS, run_checks

ROOT = Path(__file__).resolve().parents[2]


def test_the_ids_and_sources_are_listed_once() -> None:
    assert len({check[0] for check in CHECKS}) == len(CHECKS)
    for _, _, source, _ in CHECKS:
        path, _, name = source.partition("::")
        text = (ROOT / path).read_text(encoding="utf-8")
        assert f"def {name}(" in text, source


def test_answers_that_are_always_allowed_fail_every_check() -> None:
    def allow(method: str, path: str, authorization: str | None, body: Any) -> tuple[int, Any]:
        return 200, {"items": [{"id": "a", "vendor_id": "v", "state": "draft"}], "status": "ok"}

    results = run_checks(allow, lambda sub, mfa, audience: "token")
    assert [r.id for r in results if r.passed] == []


def test_answers_that_are_always_refused_fail_the_checks_that_need_an_allow() -> None:
    def refuse(method: str, path: str, authorization: str | None, body: Any) -> tuple[int, Any]:
        return 403, {"error": "forbidden", "request_id": "r"}

    results = run_checks(refuse, lambda sub, mfa, audience: "token")
    assert {r.id for r in results if r.passed} == set()
