"""T0.12 and T0.16: in the lab, on the owner's machine, started by the owner at a terminal.

    uv run pytest -q -s -m lab tests/interlock/test_lab.py

Each test asks the gate of the harness first: without a signed scope or a terminal it fails, and
nothing is started. Every test begins with a running lab of the fixed build (`make lab-up`), except
the last one, which starts it and is refused.
"""

from __future__ import annotations

import json
import os
import socket
import subprocess
import threading
import time

import pytest

from tests.support import ROOT, needs

needs("harness/gate.py", "lab/outside_in.sh", "lab/watchdog.sh", "lab/stop.sh")

pytestmark = pytest.mark.lab
SECONDS = 15


@pytest.fixture(autouse=True)
def _started_by_the_owner(request: pytest.FixtureRequest) -> None:
    if "lab" not in request.config.getoption("markexpr"):
        pytest.skip("started by the owner: uv run pytest -q -s -m lab tests/interlock")
    from harness.gate import refuse_unless_owner

    try:
        refuse_unless_owner("HEALTH")
    except SystemExit as refused:
        pytest.fail(f"refused with {refused.code}", pytrace=False)


def containers() -> list[str]:
    done = subprocess.run(
        ["docker", "ps", "--quiet", "--filter", "label=a2a.project=a2a"],
        capture_output=True,
        text=True,
        check=True,
    )
    return done.stdout.split()


def gone_within(seconds: float) -> bool:
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if not containers():
            return True
        time.sleep(0.5)
    return not containers()


def test_t0_12_outside_in_and_inside_out() -> None:
    """Check 1 is made by `make lab-up` itself, which knows the list from before."""
    assert containers(), "make lab-up first"
    done = subprocess.run(
        ["bash", "lab/outside_in.sh"], cwd=ROOT, capture_output=True, text=True, check=False
    )
    print(done.stdout)
    assert done.returncode == 0
    for line in (
        "check 2: this machine cannot reach the API in the lab",
        "check 4: control reached the API",
        "check 4: no route out",
        "check 4: no name resolves",
    ):
        assert line in done.stdout
    assert "FAILED" not in done.stdout


def test_t0_16_stop_in_the_middle_of_a_run() -> None:
    assert containers(), "make lab-up first"
    asking = subprocess.Popen(
        [
            *("docker", "compose", "-f", "lab/compose.yaml", "-p", "a2a", "--profile", "lab"),
            *("exec", "-T", "harness", "sh", "-c"),
            "while python -m roe.client --run stop-test --action HEALTH; do sleep 0.5; done",
        ],
        cwd=ROOT,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    time.sleep(3)
    subprocess.run(["bash", "lab/stop.sh"], cwd=ROOT, check=True, capture_output=True)
    stopped = time.time()
    assert gone_within(SECONDS)
    asking.wait(timeout=SECONDS)
    lines = (ROOT / "lab" / "run" / "roe.jsonl").read_text().splitlines()
    sent = [json.loads(line) for line in lines]
    assert any(line["run"] == "stop-test" and line["allowed"] for line in sent)
    late = [line for line in sent if line["allowed"] and line["at"] / 1000 > stopped]
    assert late == [], "nothing sent after the stop"


def test_t0_16_the_watchdog() -> None:
    """With a running lab again (`make lab-up`)."""
    assert containers(), "make lab-up first"
    subprocess.run(
        ["bash", "lab/watchdog.sh", "7200"],
        cwd=ROOT,
        env={**os.environ, "A2A_WATCHDOG_SECONDS": "10"},
        check=True,
        capture_output=True,
        timeout=10 + SECONDS,
    )
    assert containers() == []


def test_t0_16_a_listener_that_appears_during_lab_up() -> None:
    """Asks the question of `make lab-up` at the terminal; the owner answers it."""
    assert not containers(), "make lab-down first"
    stop = threading.Event()

    def listen() -> None:
        end = time.monotonic() + 600
        while not containers() and time.monotonic() < end:
            time.sleep(0.2)
        with socket.create_server(("127.0.0.1", 0)):
            stop.wait(300)

    thread = threading.Thread(target=listen, daemon=True)
    thread.start()
    try:
        done = subprocess.run(["bash", "lab/lab_up.sh"], cwd=ROOT, check=False, timeout=900)
    finally:
        stop.set()
    assert done.returncode == 75
    assert gone_within(SECONDS)
