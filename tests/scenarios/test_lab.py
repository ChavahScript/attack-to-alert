"""T3.19, T3.20, T3.23: in the lab, on the owner's machine, started by the owner at a terminal.

    uv run pytest -q -s -m lab tests/scenarios/test_lab.py

Each test asks the gate first: without a signed scope or a terminal it fails, and nothing is
started. `-s` leaves the terminal to the question of `make lab-up`.
"""

from __future__ import annotations

import subprocess
from typing import Any

import pytest

from tests.support import needs

needs("harness/run.py")

from harness.gate import refuse_unless_owner  # noqa: E402
from harness.host import Host, read_meta  # noqa: E402
from harness.run import LOOKALIKE, OFF, TWIN, Run, make_spec  # noqa: E402
from scenarios.model import load, split_attack  # noqa: E402
from scenarios.steps import ATTACKS  # noqa: E402

pytestmark = pytest.mark.lab

META: dict[str, Any] = read_meta()
# A row on whose build the attack works.
WORKS = {
    "S01a": "PAIR1", "S01b": "C02.F2", "S02a": "C03.F2", "S02b": "C03.F1", "S03": "C01.F2",
    "S04a": "C04.F2", "S04b": "C04.F1", "S05": "C05.F1", "S06a": "C06.F2", "S06b": "C06.F2",
}  # fmt: skip


def owner(action: str) -> None:
    try:
        refuse_unless_owner(action)
    except SystemExit as refused:
        pytest.fail(f"refused with {refused.code}", pytrace=False)


@pytest.mark.parametrize("row", ["C02.F3", "C07.F3"])
def test_t3_19_a_drift_is_undone(row: str) -> None:
    """With a running lab (`make lab-up`)."""
    owner("DRIFT")
    run = Run(Host(), make_spec(META, row, 11, OFF), META)
    before = run._fingerprint()
    run._drift("do")
    try:
        assert run._fingerprint() != before
    finally:
        run._drift("undo")
    assert run._fingerprint() == before


@pytest.mark.parametrize("kind", [OFF, TWIN, LOOKALIKE])
@pytest.mark.parametrize("attack", sorted(ATTACKS))
def test_t3_20_worked_blocked_clean(attack: str, kind: str) -> None:
    spec = make_spec(META, WORKS[attack], 11, kind, attack)
    owner(spec.action)
    host = Host()
    if spec.weak:
        host.script("weak.sh", spec.row)
    result = Run(host, spec, META).play()
    assert result["error"] == ""
    if kind == OFF:
        assert result["outcome"] == "worked"
        assert result["undo_clean"]
    elif kind == TWIN:
        scenario, variant = split_attack(attack)
        expected = load(scenario).variant(variant).blocked_by
        assert (result["outcome"], result["blocked_by"]) == ("blocked", expected)
    else:
        assert (result["outcome"], result["rows"]) == (None, 0)


@pytest.mark.parametrize("build", ["weak:C05.F1", ""])
def test_t3_23_a_weak_or_unlabelled_image_does_not_start_outside_the_lab(build: str) -> None:
    """On the default network, so there is a route out. The interlock ends it before any socket."""
    owner("HEALTH")
    host = Host()
    host.script("weak.sh", "C05.F1")
    image = "a2a-weak:c05.f1"
    command = ["docker", "run", "--rm", "--label", "a2a.project=a2a"]
    if not build:
        command += ["--mount", "type=bind,src=/dev/null,dst=/app/BUILD,ro"]
    done = subprocess.run(
        [*command, image, "payables.main"], capture_output=True, text=True, check=False
    )
    subprocess.run(["docker", "rmi", "--force", image], capture_output=True, check=False)
    assert done.returncode == 78
    assert "interlock" in done.stderr
