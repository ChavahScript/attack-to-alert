"""The 13 planted mutants of SPEC 12.2, as one replaced text each."""

from __future__ import annotations

import sys
import types
from pathlib import Path
from typing import NamedTuple

ROOT = Path(__file__).resolve().parents[2]


class Mutant(NamedTuple):
    name: str
    module: str
    old: str
    new: str


STATUS, RESIDUAL = "assurance/status.py", "assurance/residual.py"
MUTANTS = [
    Mutant("ignore env", STATUS, "or record.env != env or env not in ENVS ", ""),
    Mutant("ignore kind", STATUS, "KINDS.index(record.kind) >= KINDS.index(control.need)", "True"),
    Mutant("count unfinished records", STATUS, " or record.at > now:", ":"),
    Mutant("ignore digest", STATUS, "if r.digest == digest]", "]"),
    Mutant(
        "newest record wins",
        STATUS,
        'any(r.result == "fail" or r.exceptions for r in kept)',
        'any((r.result == "fail" or r.exceptions)'
        " and r.at == max(k.at for k in kept) for r in kept)",
    ),
    Mutant("ignore exceptions", STATUS, ' == "fail" or r.exceptions for', ' == "fail" for'),
    Mutant("error counts as pass", STATUS, 'r.result != "pass" for', 'r.result == "not_run" for'),
    Mutant(
        "zero population allowed",
        STATUS,
        "if population <= 0 or any(r.population <= 0 for r in newest):",
        "if False:",
    ),
    Mutant("inventory mismatch allowed", STATUS, "r.population != population or ", ""),
    Mutant("partial test allowed", STATUS, " or r.tested < needed for", " for"),
    Mutant("never stale", STATUS, "now - r.at > control.max_age", "False"),
    Mutant("empty list of key controls is green", RESIDUAL, "not passing or not all", "not all"),
    Mutant(
        "drop without a measurement",
        RESIDUAL,
        "before is None or after is None or after >= before:\n        return level",
        "(None not in (before, after) and after >= before):\n        return level\n"
        "    after = after or 0",
    ),
]


def load(path: str, source: str | None = None) -> types.ModuleType:
    """The module at `path`, or the same module made from another source. Not in `sys.modules`."""
    text = source if source is not None else (ROOT / path).read_text(encoding="utf-8")
    name = f"mutant_{path.replace('/', '_').removesuffix('.py')}"
    module = types.ModuleType(name)
    sys.modules[name] = module  # dataclasses look their module up while they are made
    try:
        exec(compile(text, path, "exec"), module.__dict__)
    finally:
        del sys.modules[name]
    return module


def mutate(mutant: Mutant) -> types.ModuleType:
    text = (ROOT / mutant.module).read_text(encoding="utf-8")
    if text.count(mutant.old) != 1:
        raise ValueError(f"{mutant.name}: the text to replace is there {text.count(mutant.old)}x")
    return load(mutant.module, text.replace(mutant.old, mutant.new))
