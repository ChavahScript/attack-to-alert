"""Entry point of every container: `python -m payables.boot <module> [arguments]`.

Asks the boot interlock (SPEC 4.3) before anything opens a socket, starts the watch for the kill
file (SPEC 3.5), and then runs the module. The build name is baked into the image as a file, so
that no environment variable can change it.
"""

from __future__ import annotations

import os
import runpy
import signal
import sys
import threading
import time
from pathlib import Path

from lab.interlock import CLOUD_FILES, boot_reasons, must_exit

BUILD_FILE = Path("/app/BUILD")
KILL_FILE = Path("lab/run/STOP")
REFUSED = 78
GRACE = 5.0


def _text(path: Path) -> str | None:
    try:
        return path.read_text(encoding="ascii")
    except (OSError, UnicodeError):
        return None


def _route6(path: Path) -> str | None:
    """None only when the kernel has no IPv6. Unreadable is a line that cannot be split."""
    if not path.exists():
        return None
    text = _text(path)
    return "unreadable" if text is None else text


def interlock() -> None:
    raw = _text(BUILD_FILE)
    build = raw.strip() if raw is not None else None
    reasons = boot_reasons(
        env_names=list(os.environ),
        build=build,
        has_lab_key=Path("lab/run/lab.key").is_file(),
        route4=_text(Path("/proc/net/route")),
        route6=_route6(Path("/proc/net/ipv6_route")),
        files=[f for f in CLOUD_FILES if os.path.lexists(f)],
    )
    if reasons:
        print(f"interlock: build {build}: {', '.join(reasons)}", file=sys.stderr, flush=True)
    if must_exit(build, reasons):
        sys.exit(REFUSED)


def _stopped() -> bool:
    """Only "there is no such file" means go on."""
    try:
        os.lstat(KILL_FILE)
    except FileNotFoundError:
        return False
    except OSError:
        return True
    return True


def watch_kill_file() -> None:
    while not _stopped():
        time.sleep(1.0)
    print("stopped by the kill file", file=sys.stderr, flush=True)
    os.kill(os.getpid(), signal.SIGTERM)
    time.sleep(GRACE)
    os._exit(0)


def main() -> None:
    if len(sys.argv) < 2:
        print("usage: python -m payables.boot <module> [arguments]", file=sys.stderr)
        sys.exit(2)
    interlock()
    # A plain program ends on SIGTERM with its `finally` blocks run.
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    threading.Thread(target=watch_kill_file, daemon=True, name="kill-file").start()
    module = sys.argv[1]
    sys.argv = sys.argv[1:]
    runpy.run_module(module, run_name="__main__", alter_sys=True)


if __name__ == "__main__":
    main()
