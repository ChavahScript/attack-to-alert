"""T2.17: generated mutants of the authorization module (SPEC 7.7)."""

from __future__ import annotations

from pathlib import Path

import pytest

from tests.support import needs

needs("payables/authz.py", "tools/mutate_authz.py")

from tools.mutate_authz import main, mutants  # noqa: E402

SAMPLE = '''
"""Documentation is not mutated."""
MONEY = frozenset({"a", "b"})
ROLES = {"clerk", "auditor"}


def decide(user: str, state: str | None) -> bool:
    if user == "":
        return False
    return state is None or not (user in MONEY)
'''


def test_t2_17_kinds_of_mutants() -> None:
    made = mutants(SAMPLE)
    keys = {m.key for m in made}
    assert {m.kind for m in made} >= {
        "guard dropped",
        "comparison flipped",
        "member removed",
        "role added",
        "truth value flipped",
        "and/or flipped",
        "operand dropped",
        "not dropped",
    }
    assert "decide: comparison flipped: user == '' -> user != ''" in keys
    assert "module: member removed: {'a', 'b'} -> {'a'}" in keys
    assert "module: role added: {'clerk', 'auditor'} -> {'clerk', 'auditor', 'admin'}" in keys
    assert len({m.source for m in made}) == len(made)
    assert not any("Documentation is" not in m.source for m in made)
    assert all("state: str | None" in m.source for m in made)


@pytest.mark.slow
def test_t2_17_all_killed_or_named(request: pytest.FixtureRequest, tmp_path: Path) -> None:
    if "slow" not in request.config.getoption("markexpr"):
        pytest.skip("nightly: pytest -m slow")
    assert main(["--out", str(tmp_path / "mutants.md")]) == 0
