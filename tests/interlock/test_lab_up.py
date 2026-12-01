"""T0.11: the command behind `make lab-up` refuses with exit code 75 and the code (SPEC 4.5).

Simulated: a copy of the files in a temporary folder, with `docker`, `ps`, `df` and `uv` replaced by
small programs of the test, so that nothing can be started whatever the command does. The process
gets a session of its own without a terminal, and `yes` stands on its standard input. The owner
starts this test (PLAN, M1), as everything that runs the command.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest

from tests.support import ROOT, needs

needs("lab/lab_up.sh", "lab/interlock.py", "roe/load.py")

pytestmark = pytest.mark.lab

DOCKER = """\
#!/bin/sh
echo "$@" >> "$FAKE/docker.log"
case "$*" in
    version*) echo "${FAKE_ENGINE:-29.1.0}" ;;
    "context inspect"*) echo "${FAKE_ENDPOINT:-unix:///var/run/docker.sock}" ;;
    *"a2a-dev"*config*) cat "$FAKE/config-dev.json" ;;
    *config*) cat "$FAKE/config-lab.json" ;;
    "ps "*) printf '%s' "$FAKE_WEAK" ;;
    *) echo "the test starts nothing" >&2; exit 1 ;;
esac
"""
PS = """\
#!/bin/sh
echo "COMM ARGS"
echo "/sbin/launchd /sbin/launchd"
[ -z "$FAKE_PROCESS" ] || echo "$FAKE_PROCESS"
"""
DF = """\
#!/bin/sh
echo "Filesystem 1024-blocks Used Available Capacity Mounted"
echo "/dev/disk 1000000000 1 ${FAKE_FREE:-900000000} 1% /"
"""
UV = f"""\
#!/bin/sh
shift
while [ "${{1#--}}" != "$1" ]; do shift; done
[ "$1" = python ] && shift
exec {sys.executable} "$@"
"""


@pytest.fixture(autouse=True)
def _started_by_the_owner(request: pytest.FixtureRequest) -> None:
    if "lab" not in request.config.getoption("markexpr"):
        pytest.skip("started by the owner: uv run pytest -q -m lab tests/interlock")


@pytest.fixture
def tree(tmp_path: Path) -> Path:
    for folder in ("lab", "roe"):
        shutil.copytree(
            ROOT / folder,
            tmp_path / folder,
            ignore=shutil.ignore_patterns("run", "scope.yaml", "__pycache__"),
        )
    fake = tmp_path / "fake"
    (fake / "bin").mkdir(parents=True)
    for name, text in {"docker": DOCKER, "ps": PS, "df": DF, "uv": UV}.items():
        (fake / "bin" / name).write_text(text)
        (fake / "bin" / name).chmod(0o755)
    for profile in ("lab", "dev"):
        good = json.loads(
            (ROOT / "tests" / "interlock" / "bad" / f"good_{profile}.json").read_text()
        )
        (fake / f"config-{profile}.json").write_text(json.dumps(good["config"]))
    now = int(time.time())
    write_scope(tmp_path, now - 60, now + 3600)
    return tmp_path


def write_scope(tree: Path, start: int, end: int, owner: str = "test") -> None:
    example = (ROOT / "roe" / "scope.example.yaml").read_text()
    text = example.replace('owner: ""', f'owner: "{owner}"')
    text = text.replace('signed_on: ""', 'signed_on: "2026-12-01"')
    (tree / "roe" / "scope.yaml").write_text(
        text.replace("window: [0, 0]", f"window: [{start}, {end}]")
    )


def lab_up(tree: Path, **env: str) -> tuple[int, str]:
    fake = tree / "fake"
    clean = {k: v for k, v in os.environ.items() if not k.startswith(("A2A_", "AWS_", "DOCKER_"))}
    done = subprocess.run(
        ["bash", str(tree / "lab" / "lab_up.sh")],
        cwd=tree,
        env={
            **clean,
            "PATH": f"{fake / 'bin'}:{os.environ['PATH']}",
            "PYTHONPATH": str(tree),
            "FAKE": str(fake),
            "FAKE_WEAK": "",
            "FAKE_PROCESS": "",
            **env,
        },
        input="yes\n" * 5,
        capture_output=True,
        text=True,
        start_new_session=True,
        check=False,
        timeout=60,
    )
    started = (fake / "docker.log").read_text()
    assert " up" not in started, "nothing was started"
    return done.returncode, done.stdout + done.stderr


REFUSALS: dict[str, list[dict[str, str]]] = {
    "LU1": [
        {"FAKE_ENGINE": "27.5.1"},
        {"FAKE_ENGINE": "9.0.0"},
        {"FAKE_ENDPOINT": "tcp://192.0.2.1:2376"},
    ],
    "LU2": [
        *({"FAKE_PROCESS": f"/usr/bin/{n} {n}"} for n in ("cloudflared", "ngrok", "tailscaled")),
        {"FAKE_PROCESS": "/opt/zrok zrok share"},
        {"FAKE_PROCESS": "/usr/bin/ssh ssh -N -R 80:localhost:8000 x.example.com"},
    ],
    "LU3": [{"AWS_PROFILE": "x"}, {"AZURE_X": "x"}, {"GOOGLE_X": "x"}, {"GCP_X": "x"}],
    "LU6": [{"FAKE_FREE": str(5 * 1024 * 1024 - 1)}],
    "LU7": [{"FAKE_WEAK": "0123456789ab"}],
}


@pytest.mark.parametrize(
    ("code", "env"), [(code, env) for code, rows in REFUSALS.items() for env in rows]
)
def test_t0_11_refusal(tree: Path, code: str, env: dict[str, str]) -> None:
    status, out = lab_up(tree, **env)
    assert status == 75, out
    assert code in out


@pytest.mark.parametrize("profile", ["lab", "dev"])
def test_t0_11_lu4(tree: Path, profile: str) -> None:
    path = tree / "fake" / f"config-{profile}.json"
    path.write_text(path.read_text().replace("127.0.0.1", "0.0.0.0"))
    path.write_text(path.read_text().replace('"internal": true', '"internal": false'))
    status, out = lab_up(tree)
    assert status == 75, out
    assert "LU4" in out


@pytest.mark.parametrize("case", ["missing", "unsigned", "over", "not yet", "too long"])
def test_t0_11_lu5(tree: Path, case: str) -> None:
    now = int(time.time())
    if case == "missing":
        (tree / "roe" / "scope.yaml").unlink()
    elif case == "unsigned":
        write_scope(tree, now - 60, now + 60, owner="")
    elif case == "over":
        write_scope(tree, now - 120, now - 60)
    elif case == "not yet":
        write_scope(tree, now + 600, now + 1200)
    else:
        write_scope(tree, now - 60, now + 91 * 86400)
    status, out = lab_up(tree)
    assert status == 75, out
    assert "LU5" in out


def test_t0_11_lu8_a_piped_answer_is_not_an_answer(tree: Path) -> None:
    status, out = lab_up(tree)
    assert status == 75, out
    assert "LU8" in out
    for number in range(1, 8):
        assert f"LU{number}" not in out
