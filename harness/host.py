"""The owner's machine: `docker compose` on the project `a2a` and scripts of `lab/`, nothing else.

No container holds the Docker socket, so a step that is not HTTP is started here, after the guard
inside a harness container allowed it (SPEC 3.5).
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import time
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
RUN = ROOT / "lab" / "run"
BOX = RUN / "box" / "harness"
COMPOSE = ("docker", "compose", "-f", "lab/compose.yaml", "-p", "a2a", "--profile", "lab")
SHARED = ("telemetry", "alerts", "spool", "log")
SCRIPTS = frozenset({"weak.sh", "lab_up.sh", "lab_down.sh"})


class HostError(Exception):
    """A command ended with another code than 0. `code` is the code of SPEC 17."""

    def __init__(self, what: str, code: int) -> None:
        super().__init__(f"{what} ended with {code}")
        self.code = code


class Host:
    def script(self, name: str, *args: str) -> None:
        if name not in SCRIPTS:
            raise ValueError(f"not a script of the harness: {name}")
        done = subprocess.run(["bash", f"lab/{name}", *args], cwd=ROOT, check=False)
        if done.returncode:
            raise HostError(name, done.returncode)

    def inside(self, service: str, *args: str, text: str = "", quiet: bool = False) -> str:
        """A command in a running container; its standard output."""
        done = subprocess.run(
            [*COMPOSE, "exec", "-T", service, *args],
            cwd=ROOT, input=text, capture_output=True, text=True, check=False,
        )  # fmt: skip
        if done.returncode and not quiet:
            raise HostError(
                f"{service}: {' '.join(args[:3])}: {done.stderr[-300:]}", done.returncode
            )
        return done.stdout

    def start(self, service: str, *args: str) -> subprocess.Popen[str]:
        """The same in the background."""
        return subprocess.Popen(
            [*COMPOSE, "exec", "-T", service, *args],
            cwd=ROOT, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, text=True,
        )  # fmt: skip

    def compose(self, verb: str, service: str) -> None:
        if verb not in ("stop", "start"):
            raise ValueError("a service is stopped or started")
        done = subprocess.run([*COMPOSE, verb, service], cwd=ROOT, check=False)
        if done.returncode:
            raise HostError(f"{verb} {service}", done.returncode)

    def running(self) -> list[str]:
        done = subprocess.run(
            [*COMPOSE, "ps", "--services", "--status", "running"],
            cwd=ROOT, capture_output=True, text=True, check=True,
        )  # fmt: skip
        return sorted(done.stdout.split())

    def contain(self, alert_id: str, code: Any) -> bool:
        """Containment with the approval given at once. `code(plan)` makes the code, or ""."""
        command = [*COMPOSE, "exec", "-T", "respond", "python", "-m", "respond.contain",
                   "--alert", alert_id, "--approver", "u-t1-admin"]  # fmt: skip
        with subprocess.Popen(
            command, cwd=ROOT, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, text=True,
        ) as process:  # fmt: skip
            assert process.stdin is not None
            assert process.stdout is not None
            plan = ""
            for line in process.stdout:
                words = line.split()
                if words[:1] == ["plan"]:
                    plan = words[1]
                if words[:1] == ["undo"]:
                    break
            process.stdin.write(f"{code(plan) if plan else ''}\n")
            process.stdin.close()
            process.stdout.read()
            return process.wait() == 0

    def checks(
        self,
        run: str,
        controls: Sequence[str],
        patches: Sequence[Path],
        folder: Path,
        findings: Path | None = None,
    ) -> dict[str, Any]:
        """The controls' checks against this build (SPEC 11.1 step 7), from a copy of its own tree.

        Records go to `folder` and never to `evidence/`: a row must not turn `main` red. With
        `findings` no lab is asked: these are the rows of C09, which have no lab.
        """
        from tools.kill_matrix import apply, environment

        with tempfile.TemporaryDirectory(prefix="a2a-row-") as copy:
            tree = Path(copy).resolve() / "tree"
            # A clone and not an export: the age of a finding is read from the history.
            subprocess.run(
                ["git", "clone", "--quiet", str(ROOT), str(tree)], check=True, capture_output=True
            )
            for patch in patches:
                apply(patch, tree)
            named = [x for c in controls for x in ("--control", c)]
            more = ["--findings", str(findings)] if findings else ["--lab"]
            env = environment(tree)
            if findings is None:
                share(tree)
            done = subprocess.run(
                [sys.executable, "-m", "assurance.collect", "--row", run, *more,
                 "--out", str(folder), *named],
                cwd=tree, env=env, capture_output=True, text=True, check=False,
            )  # fmt: skip
        if done.returncode:
            raise HostError(f"checks of {run}: {done.stderr[-300:]}", done.returncode)
        return dict(json.loads((folder / "evidence.json").read_text(encoding="utf-8")))

    def record(self, run: str) -> dict[str, Any]:
        path = BOX / "runs" / run / "record.json"
        return dict(json.loads(path.read_text(encoding="utf-8")))

    def save_record(self, run: str, record: Mapping[str, Any]) -> None:
        path = BOX / "runs" / run / "record.json"
        path.write_text(json.dumps(record), encoding="utf-8")

    def put(self, run: str, name: str, text: str) -> None:
        """A file for the steps of a run: a list of requests of the outside set."""
        path = BOX / "runs" / run / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    def flag(self, run: str, name: str) -> None:
        (BOX / "runs" / run / name).touch()

    def lines(self, name: str) -> list[dict[str, Any]]:
        """The complete lines of a file of the lab, `alerts/alerts.jsonl` for example."""
        path = RUN / name
        if not path.exists():
            return []
        data = path.read_bytes()
        return [json.loads(x) for x in data[: data.rfind(b"\n") + 1].splitlines()]

    def now_ms(self) -> int:
        return time.time_ns() // 1_000_000

    def wait(self, seconds: float) -> None:
        time.sleep(seconds)


def share(tree: Path, state: Path = RUN) -> None:
    """What the lab writes, where the checks in a copy of the tree look for it."""
    target = tree / "lab" / "run"
    target.mkdir(parents=True, exist_ok=True)
    for name in SHARED:
        (target / name).symlink_to(state / name, target_is_directory=True)


def database_ready() -> bool:
    """The checks of a row need the database of `make dev-up` beside the lab."""
    from migrations.apply import open_cluster

    return open_cluster() is not None


def read_meta(path: Path = ROOT / "weak" / "meta.yaml") -> dict[str, Any]:
    """`weak/meta.yaml`, and beside it the held-out rows that were delivered, read and may run."""
    import yaml

    from harness.heldout import delivered

    meta = dict(yaml.safe_load(path.read_text(encoding="utf-8")))
    more = delivered() if path == ROOT / "weak" / "meta.yaml" else {}
    return {k: {**v, **more.get(k, {})} for k, v in meta.items()}


def patch_file(meta: Mapping[str, Any], name: str) -> Path:
    """A patch of `weak/`, or of a delivered held-out row, whose entry says where it is."""
    return Path(meta["patches"][name].get("path", ROOT / "weak" / f"{name}.patch"))


def python(*args: str) -> Sequence[str]:
    return ("python", "-m", *args)
