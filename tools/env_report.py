"""`make env`: what a results file was made with (docs/EVALUATION.md section 14).

Left out on purpose: serial numbers, MAC addresses, user names, host and network names, home paths.
"""

from __future__ import annotations

import hashlib
import json
import platform
import re
import subprocess
import sys
import time
import tomllib
from importlib import metadata
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
SEEDS = {"benign": [101, 102, 103], "rows": [11, 12, 13], "detection": list(range(21, 31))}


def output(*command: str) -> str:
    """The first line a command prints, or an empty text if it is not there."""
    try:
        done = subprocess.run(command, capture_output=True, text=True, timeout=20, cwd=ROOT)
    except (OSError, subprocess.TimeoutExpired):
        return ""
    return (
        done.stdout.strip().splitlines()[0] if done.returncode == 0 and done.stdout.strip() else ""
    )


def files_hash(*patterns: str) -> str:
    """SHA-256 over path and hash of each file, in the form of SPEC 12.1. Empty if there is none."""
    files = sorted({p.relative_to(ROOT).as_posix() for g in patterns for p in ROOT.glob(g)})
    lines = [f"{f}\0{hashlib.sha256((ROOT / f).read_bytes()).hexdigest()}\n" for f in files]
    return hashlib.sha256("".join(lines).encode()).hexdigest() if lines else ""


def power() -> str:
    text = output("pmset", "-g", "batt")
    found = re.search(r"'([A-Za-z ]+)'", text)
    return found[1] if found else ""


def memory_gib() -> int:
    size = output("sysctl", "-n", "hw.memsize")
    if size.isdigit():
        return int(size) // 2**30
    info = Path("/proc/meminfo")
    if info.exists():
        return int(info.read_text().split()[1]) // 2**20
    return 0


def processor() -> str:
    return output("sysctl", "-n", "machdep.cpu.brand_string") or platform.machine()


def report() -> dict[str, Any]:
    with (ROOT / "SOURCES.toml").open("rb") as file:
        sources = tomllib.load(file)["source"]
    packages = {d.metadata["Name"]: d.version for d in metadata.distributions()}
    return {
        "made": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "commit": output("git", "rev-parse", "HEAD"),
        "tree": "dirty" if output("git", "status", "--porcelain") else "clean",
        "python": platform.python_version(),
        "platform": f"{platform.system()} {platform.release()} {platform.machine()}",
        "processor": processor(),
        "memory_gib": memory_gib(),
        "power": power(),
        "uv": output("uv", "--version"),
        "docker_engine": output("docker", "version", "--format", "{{.Server.Version}}"),
        "docker_platform": output(
            "docker", "version", "--format", "{{.Server.Os}}/{{.Server.Arch}}"
        ),
        "docker_compose": output("docker", "compose", "version", "--short"),
        "packages": dict(sorted(packages.items())),
        "sources": {s["name"]: s["version"] for s in sources},
        "images": {s["name"]: s["sha256"] for s in sources if s["kind"] == "image"},
        "rules_hash": files_hash("rules/R*.yml"),
        "engine_hash": files_hash("engine/*.py"),
        "scanners": {},
        "seeds": SEEDS,
    }


def main() -> int:
    path = ROOT / "results" / f"env-{time.strftime('%Y-%m-%d', time.gmtime())}.json"
    path.parent.mkdir(exist_ok=True)
    text = json.dumps(report(), indent=2, sort_keys=True) + "\n"
    path.write_text(text, encoding="utf-8")
    print(path.relative_to(ROOT))
    return 0


if __name__ == "__main__":
    sys.exit(main())
