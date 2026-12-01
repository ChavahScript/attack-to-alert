"""Opening the outside set: only against the frozen rules and engine, and written down (SPEC 11.6).

The set is the folder `data/outside/`, which git ignores, and a committed list of its files,
`scenarios/outside.sha256` (hash, two spaces, name). Order of the checks: first the freeze, then the
list, then the files. Nothing in `data/outside/` is touched before the first two have passed.
"""

from __future__ import annotations

import hashlib
from datetime import date
from pathlib import Path

from evalkit.freeze import digest, problems

FOLDER = "data/outside"
LIST = "scenarios/outside.sha256"
COMMAND = "make eval SET=outside"


class Refused(Exception):
    """The set stays closed."""


def open_outside(root: Path, today: date) -> list[Path]:
    """The files of the set, after every check. The opening is in LOG.md before they are named."""
    found = problems(root)
    if found:
        raise Refused("; ".join(found))
    listed = _listed(root / LIST)
    files = sorted(p for p in (root / FOLDER).rglob("*") if p.is_file())
    names = {p.relative_to(root / FOLDER).as_posix(): p for p in files}
    if names.keys() != listed.keys():
        raise Refused(f"{FOLDER} does not hold exactly the files of {LIST}")
    for name, path in names.items():
        if hashlib.sha256(path.read_bytes()).hexdigest() != listed[name]:
            raise Refused(f"{name} has another hash than the committed one")
    log = root / "LOG.md"
    line = f"OPENED   {today.isoformat()}  set: outside  hash of rules and engine: {digest(root)}"
    with log.open("a", encoding="utf-8") as file:
        file.write(f"\n{line}  by command: {COMMAND}\n")
    return files


def not_opened(root: Path) -> list[str]:
    """Why a run of the set may not start: it was never opened, or the rules changed since."""
    log = (root / "LOG.md").read_text(encoding="utf-8") if (root / "LOG.md").exists() else ""
    line = f"set: outside  hash of rules and engine: {digest(root)}"
    if any(x.startswith("OPENED") and line in x for x in log.splitlines()):
        return []
    return [f"not opened with these rules and this engine: {COMMAND}"]


def _listed(path: Path) -> dict[str, str]:
    if not path.exists():
        raise Refused(f"{path.name} does not exist: no hashes were committed")
    out = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        value, _, name = line.partition("  ")
        if len(value) != 64 or not name:
            raise Refused(f"{path.name}: not a hash and a name: {line[:80]}")
        out[name] = value
    if not out:
        raise Refused(f"{path.name} is empty")
    return out
