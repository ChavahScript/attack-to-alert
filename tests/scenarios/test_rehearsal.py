"""Whole runs in one process (`rehearsal.py`): do the parts of SPEC 11.1 fit together?

On `main` every attack is blocked by the layer of SCENARIOS section 2, and its look-alike is quiet.
With `A2A_REHEARSE=<row>` the tree is taken to be the build of that row (tools/rehearse.py).
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import pytest

from tests.support import ROOT, TestDatabase, needs, running_api

needs("harness/run.py", "engine/run.py", "collector/run.py", "respond/contain.py")

import json  # noqa: E402

from harness import run as harness  # noqa: E402
from harness.host import read_meta  # noqa: E402
from scenarios.model import load, split_attack  # noqa: E402
from scenarios.steps import ATTACKS  # noqa: E402
from tests.scenarios.rehearsal import KEY, rehearsal  # noqa: E402
from tests.security.world import bypassing_role  # noqa: E402

pytestmark = [pytest.mark.db, pytest.mark.slow]
META = read_meta()
ROW = os.environ.get("A2A_REHEARSE", "")


def play(
    database: TestDatabase, folder: Path, spec: harness.Spec, dsn: str = ""
) -> tuple[dict[str, Any], Any]:
    changes: dict[str, Any] = {"lab_key": KEY} | ({"dsn": dsn} if dsn else {})
    with (
        running_api(database, folder, **changes) as api,
        rehearsal(api, database, folder / "run") as world,
    ):
        result = harness.Run(world, spec, META).play()  # type: ignore[arg-type]
        return result, world


@pytest.fixture(autouse=True)
def _no_checks(monkeypatch: pytest.MonkeyPatch) -> None:
    """The checks of a row are another test (T6.08); here they would need the lab."""
    monkeypatch.setattr(harness, "CHECKS", ROOT / "nothing")


@pytest.mark.skipif(bool(ROW), reason="this tree is the build of a row")
@pytest.mark.parametrize("attack", list(ATTACKS))
def test_every_attack_is_blocked_on_main(
    attack: str, database: TestDatabase, tmp_path: Path
) -> None:
    spec = harness.make_spec(META, "", 11, harness.TWIN, attack)
    result, _ = play(database, tmp_path, spec)
    scenario, variant = split_attack(attack)
    assert (result["outcome"], result["error"]) == ("blocked", "")
    assert result["blocked_by"] == load(scenario).variant(variant).blocked_by
    assert (result["wrong_alerts"], result["wrong_rules"]) == (0, [])
    assert result["undo_clean"] is True


@pytest.mark.skipif(bool(ROW), reason="this tree is the build of a row")
@pytest.mark.parametrize("attack", list(ATTACKS))
def test_every_look_alike_is_quiet(attack: str, database: TestDatabase, tmp_path: Path) -> None:
    spec = harness.make_spec(META, "", 11, harness.LOOKALIKE, attack)
    result, _ = play(database, tmp_path, spec)
    assert (result["outcome"], result["error"]) == (None, "")
    assert (result["wrong_alerts"], result["wrong_rules"]) == (0, [])
    assert result["levels"] in ([], ["low"])


@pytest.mark.skipif(not ROW, reason="needs the tree of a row: python -m tools.rehearse")
def test_the_row(database: TestDatabase, tmp_path: Path) -> None:
    """Prints what came out. What is expected stands in weak/meta.yaml and is compared outside."""
    spec = harness.make_spec(META, ROW, 11, harness.OFF)
    if spec.drift == "DR1":
        # The right to bypass row security as a scratch role has it. No role of the project changes.
        with bypassing_role(database) as dsn:
            result, world = play(database, tmp_path, without_drift(spec), dsn)
    else:
        result, world = play(database, tmp_path, spec)
    opened = [a["rule_id"] for a in world.lines("alerts/alerts.jsonl") if a["change"] == "OPEN"]
    out = os.environ["A2A_REHEARSE_OUT"]
    Path(out).write_text(json.dumps({**result, "opened": opened}))


def without_drift(spec: harness.Spec) -> harness.Spec:
    from dataclasses import replace

    return replace(spec, drift="none")
