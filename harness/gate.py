"""What every command of the harness asks first. No flag, variable or argument skips it.

The rules are the guard's own (SPEC 3.2): a signed scope in its window, no kill file, no cloud or
proxy variable, an allowed action. On the owner's machine the run must also be started at a
terminal; inside the containers the client asks the guard again for every request.
"""

from __future__ import annotations

import os
import sys
import time
from collections.abc import Callable
from pathlib import Path

from roe.guard import Attempt, Scope, World, authorise
from roe.load import SCOPE_FILE, ScopeError, load_scope

REFUSED, NO_TERMINAL = 78, 75
PROBE = "http://api:8000/"


def reason(
    scope: Scope | None, action: str, now: int, env_names: frozenset[str], stopped: bool
) -> str:
    """The guard's answer, without a request: only conditions 1 to 12 can refuse here."""
    world = World(
        kill_file=stopped,
        env_names=env_names,
        resolve=lambda _: ["172.30.77.10"],
        challenge=lambda *_: True,
    )
    return authorise(scope, Attempt(PROBE, action, now, 0, 0), world).reason


def signed(action: str, scope_file: Path = SCOPE_FILE, run_dir: Path = Path("lab/run")) -> str:
    """ "allowed", or why not."""
    try:
        scope = load_scope(scope_file)
    except ScopeError as error:
        return str(error)
    stopped = os.path.lexists(run_dir / "STOP")
    return reason(scope, action, int(time.time()), frozenset(os.environ), stopped)


def at_terminal() -> bool:
    """A pipe, a script or a schedule has no terminal to answer from (SPEC 3.6)."""
    try:
        fd = os.open("/dev/tty", os.O_RDWR | os.O_NOCTTY)
    except OSError:
        return False
    os.close(fd)
    return sys.stdin.isatty()


def refuse_unless_signed(action: str, ask: Callable[[str], str] = signed) -> None:
    answer = ask(action)
    if answer != "allowed":
        print(f"refused: {answer}", file=sys.stderr)
        raise SystemExit(REFUSED)


def refuse_unless_owner(action: str) -> None:
    """For commands on the owner's machine that start a lab, a weak build or an attack."""
    refuse_unless_signed(action)
    if not at_terminal():
        print("refused: runs are started by the owner, at a terminal", file=sys.stderr)
        raise SystemExit(NO_TERMINAL)
