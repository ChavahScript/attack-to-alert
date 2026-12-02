"""Held-out rows and outside attacks as delivered files (GOVERNANCE 7, CONTROLS 4, SPEC 11.6).

A delivered file is data until the owner has read every line and said so. Nothing here runs one.

    python -m harness.heldout ready C01.H      exit 0 if this row may be built, else 77 and why
"""

from __future__ import annotations

import argparse
import hashlib
import re
import subprocess
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml

from evalkit.freeze import digest

ROOT = Path(__file__).resolve().parents[1]
REFUSED = 77  # SPEC 17: a frozen thing was changed or opened too early
CLASSES = {
    "C01": "F4", "C02": "F4", "C03": "F5", "C04": "F5", "C05": "F4", "C06": "F3", "C07": "F5",
    "C08": "F3", "C09": "F2",
}  # fmt: skip
# CONTROLS 4, rule 7.
ATTACKS = {
    "C01": "S01a", "C02": "S01a", "C03": "S02a", "C04": "S04a", "C05": "S05", "C06": "S06a",
    "C07": "S01a", "C08": "S05", "C09": "none",
}  # fmt: skip
KEYS = {"control", "class", "kind", "change", "undo", "service", "names", "why"}
SERVICES = ("api", "idp", "db", "collector", "respond")
MOST_LINES = 6
# What a patch may not touch: what keeps the lab closed, attacks, truth and the frozen parts.
# `payables/boot.py` asks the boot interlock and watches the kill file in each container (4.3).
# In lower case, as the paths of a patch are compared.
CLOSED = ("roe/", "lab/", "harness/", "witness/", "scenarios/", "evalkit/", "engine/", "rules/",
          "tests/", "weak/", "tools/", ".github/", "data/", "results/", "evidence/",
          "payables/boot.py")  # fmt: skip
OPEN_FOR_C09 = ("lab/compose.yaml", "lab/dockerfile", ".github/workflows/scan.yml")
HUNK = re.compile(r"@@ -\d+(?:,(\d+))? \+\d+(?:,(\d+))? @@")
PLAIN_NAME = re.compile(r"[A-Za-z0-9._-]+/[A-Za-z0-9._/-]+")
NOT_IN_SQL = re.compile(
    r"\\|\b(program|extension|dblink|pg_read|pg_write|pg_ls|lo_import|lo_export|postgres_fdw|"
    r"alter\s+system|password)",
    re.IGNORECASE,
)
ADDRESS = re.compile(r"https?://|\b\d{1,3}(\.\d{1,3}){3}\b", re.IGNORECASE)


@dataclass(frozen=True)
class Set:
    """One of the three sets: its names, where its hashes are committed and what it waits for."""

    names: tuple[str, ...]
    hashes: str
    folder: str
    starts_after: str  # tag
    opens_after: str  # tag


SETS = {
    "rows": Set(
        tuple(f"{c}.H.yaml" for c, k in CLASSES.items() if k != "F5"), "weak/heldout-rows.sha256",
        "data/heldout", "tests-freeze-1", "tests-freeze-2",
    ),
    "f5": Set(
        tuple(f"{c}.H.yaml" for c, k in CLASSES.items() if k == "F5"), "weak/heldout-f5.sha256",
        "data/heldout", "tests-freeze-2", "tests-freeze-2",
    ),
    "outside": Set(
        tuple(f"O{n}.jsonl" for n in range(1, 7)), "scenarios/outside.sha256", "data/outside",
        "tests-freeze-1", "rules-freeze-1",
    ),
}  # fmt: skip
# SPEC 11.6. `tests/security/` is fixed by the first tag, the rest by the second.
FROZEN = {
    "tests-freeze-1": ("tests/security",),
    "tests-freeze-2": (
        "tests/security", "tests/assurance", "assurance", "gov/controls.yaml", "weak/meta.yaml",
    ),
    "rules-freeze-1": (":(glob)rules/R*.yml", ":(glob)engine/*.py"),
}  # fmt: skip


class NotUsable(ValueError):
    """A delivered file that has not the fixed form. It is printed as "not usable" and not run."""


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def git(root: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-C", str(root), *args], capture_output=True, text=True, check=False
    )


def has_tag(root: Path, tag: str) -> bool:
    return git(root, "rev-parse", "--verify", "--quiet", f"refs/tags/{tag}").returncode == 0


def changed_since(root: Path, tag: str) -> list[str]:
    """Frozen files that differ from the tag, in the working tree. A missing tag is a difference."""
    if not has_tag(root, tag):
        return [f"the tag {tag} does not exist"]
    paths = FROZEN[tag]
    diff = git(root, "diff", "--name-only", tag, "--", *paths).stdout.split()
    new = git(root, "ls-files", "--others", "--exclude-standard", "--", *paths).stdout.split()
    return [f"{p} is not as in {tag}" for p in sorted({*diff, *new})]


def listed(text: str, names: Sequence[str]) -> dict[str, str]:
    """A list of hashes: exactly these names, each with 64 hex digits."""
    out = {}
    for line in text.splitlines():
        value, _, name = line.partition("  ")
        if not re.fullmatch(r"[0-9a-f]{64}", value) or name in out:
            raise NotUsable(f"not a hash and a name: {line[:80]}")
        out[name] = value
    if sorted(out) != sorted(names):
        raise NotUsable(f"the list names {sorted(out)}, expected {sorted(names)}")
    return out


def parse(name: str, text: str) -> dict[str, Any]:
    """One delivered row, or NotUsable."""
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as error:
        raise NotUsable(f"{name}: {error}") from None
    if not isinstance(data, dict) or set(data) != KEYS:
        raise NotUsable(f"{name}: the keys are {sorted(KEYS)}")
    control = name.partition(".")[0]
    if (data["control"], data["class"]) != (control, CLASSES.get(control)):
        raise NotUsable(f"{name}: control or class")
    if not isinstance(data["why"], str) or not _texts(data["names"]):
        raise NotUsable(f"{name}: why is a text, names is a list of texts")
    if ADDRESS.search(text):
        raise NotUsable(f"{name}: an address")
    kind = data["kind"]
    if kind not in (("check",) if data["class"] == "F5" else ("patch", "sql", "command")):
        raise NotUsable(f"{name}: kind {kind!r}")
    if kind in ("patch", "check"):
        _patch(name, control, kind, data)
    elif kind == "sql":
        _sql(name, data)
    else:
        _command(name, data)
    return data


def _texts(value: object) -> bool:
    return isinstance(value, list) and all(isinstance(v, str) and v for v in value)


def _patch(name: str, control: str, kind: str, data: Mapping[str, Any]) -> None:
    if not isinstance(data["change"], str) or (data["undo"], data["service"]) != ("none", "none"):
        raise NotUsable(f"{name}: a patch is a text, without undo and service")
    paths, changed = read_diff(name, data["change"])
    if not 1 <= changed <= MOST_LINES:
        raise NotUsable(f"{name}: {changed} changed lines")
    if not paths:
        raise NotUsable(f"{name}: no unified diff")
    for path in paths:
        own = kind == "check" and path == f"assurance/checks/{control.lower()}.py"
        allowed = kind == "patch" and not path.startswith((*CLOSED, "assurance/", "gov/", "docs/"))
        for_c09 = control == "C09" and kind == "patch" and path in OPEN_FOR_C09
        if not (own or allowed or for_c09) or path.startswith(("/", ".git/")) or ".." in path:
            raise NotUsable(f"{name}: may not change {path}")
    if re.search(r"^(GIT binary patch|rename |copy |new mode|old mode)", data["change"], re.M):
        raise NotUsable(f"{name}: only text is changed")


def read_diff(name: str, diff: str) -> tuple[list[str], int]:
    """The paths a unified diff changes, as `git apply` reads them, and its changed lines.

    git drops the first part of every name (`-p1`), whatever it is, and reads a quoted name as C
    text; the file system of a Mac does not tell capitals apart. So a name is taken after its first
    slash and in lower case, and a name that is not plain is not usable. The lines of a hunk are
    counted by its header, so that a removed line `-- x` is a change and not the name of a file.
    """
    paths: set[str] = set()
    changed = old = new = 0
    for line in diff.splitlines():
        if old > 0 or new > 0:
            mark = line[:1] or " "  # an empty line is an empty line of context to git
            if mark not in "+- \\":
                raise NotUsable(f"{name}: a hunk is shorter than its header says")
            old -= mark in "- "
            new -= mark in "+ "
            changed += mark in "+-"
        elif hunk := HUNK.match(line):
            old, new = (1 if n is None else int(n) for n in hunk.groups())
        elif line.startswith(("--- ", "+++ ")):
            paths.add(_path(name, line[4:].partition("\t")[0]))
        elif line.startswith("diff --git "):
            words = line.split(" ")
            if len(words) != 4:
                raise NotUsable(f"{name}: a name that git would read otherwise: {line[:80]}")
            paths |= {_path(name, word) for word in words[2:]}
        elif line.startswith(("+", "-")):
            # git passes over it, and whoever reads the patch would count it.
            raise NotUsable(f"{name}: a changed line outside a hunk: {line[:80]}")
    if old > 0 or new > 0:
        raise NotUsable(f"{name}: a hunk is shorter than its header says")
    return sorted(paths - {"/dev/null"}), changed


def _path(name: str, text: str) -> str:
    if text == "/dev/null":
        return text
    if not PLAIN_NAME.fullmatch(text):
        raise NotUsable(f"{name}: a name that git would read otherwise: {text[:80]}")
    path = text.partition("/")[2].lower()
    if any(part in ("", ".", "..") for part in path.split("/")):
        raise NotUsable(f"{name}: may not change {path}")
    return path


def _sql(name: str, data: Mapping[str, Any]) -> None:
    if data["service"] != "none":
        raise NotUsable(f"{name}: sql goes to the lab database")
    for key in ("change", "undo"):
        text = data[key]
        if not isinstance(text, str) or not text.strip() or NOT_IN_SQL.search(text):
            raise NotUsable(f"{name}: {key} is not plain SQL")


def _command(name: str, data: Mapping[str, Any]) -> None:
    if data["service"] not in SERVICES:
        raise NotUsable(f"{name}: service is one of {', '.join(SERVICES)}")
    for key in ("change", "undo"):
        if not data[key] or not _texts(data[key]) or len(data[key]) > 20:
            raise NotUsable(f"{name}: {key} is a list of 1 to 20 words")


def why_closed(root: Path, which: str) -> list[str]:
    """Why a set may not be used now. Empty: delivered, unchanged, read, and everything frozen."""
    it = SETS[which]
    problems = []
    for tag in {it.starts_after, it.opens_after} & set(FROZEN):
        problems += changed_since(root, tag)
    try:
        hashes = listed((root / it.hashes).read_text(encoding="utf-8"), it.names)
    except (OSError, NotUsable) as error:
        return [*problems, f"{it.hashes}: {error}"]
    folder = root / it.folder
    for name, value in hashes.items():
        path = folder / name
        if not path.is_file() or sha256(path.read_bytes()) != value:
            problems.append(f"{name} is not delivered, or has another hash than the committed one")
    mark = folder / f"{which}.read"
    if not mark.is_file() or mark.read_text(encoding="ascii").strip() != list_hash(root, which):
        problems.append(f"not read by the owner yet: python -m tools.heldout read {which}")
    return problems


def list_hash(root: Path, which: str) -> str:
    return sha256((root / SETS[which].hashes).read_bytes())


def set_of(row: str) -> str:
    return "f5" if CLASSES.get(row.partition(".")[0]) == "F5" else "rows"


def patch_path(root: Path, row: str) -> Path:
    return root / SETS["rows"].folder / f"{row}.patch"


def delivered(root: Path = ROOT) -> dict[str, dict[str, Any]]:
    """What weak/meta.yaml holds for own rows, for the held-out rows that may be used now."""
    rows, patches, drifts = {}, {}, {}
    for which in ("rows", "f5"):
        if not (root / SETS[which].hashes).exists() or why_closed(root, which):
            continue
        for name in SETS[which].names:
            row = name.removesuffix(".yaml")
            text = (root / SETS[which].folder / name).read_text(encoding="utf-8")
            try:
                data = parse(name, text)
            except NotUsable:
                continue  # printed as "not usable" by tools.heldout, and not run
            in_tree = data["kind"] in ("patch", "check")
            rows[row] = {
                "control": data["control"], "class": data["class"], "set": "heldout",
                "build": [row] if in_tree else [], "drift": "none" if in_tree else row,
                "scenario": ATTACKS[data["control"]],
            }  # fmt: skip
            if in_tree:
                patches[row] = {
                    "row": [row], "names": data["names"], "path": str(patch_path(root, row)),
                    "set": "heldout",
                }  # fmt: skip
            else:
                drifts[row] = {"row": [row], "names": data["names"], **_way(data)}
    return {"rows": rows, "patches": patches, "drifts": drifts}


def _way(data: Mapping[str, Any]) -> dict[str, Any]:
    if data["kind"] == "command":
        return {"service": data["service"], "do": data["change"], "undo": data["undo"]}
    psql = ["psql", "-v", "ON_ERROR_STOP=1", "-q", "-U", "postgres", "-d", "payables", "-c"]
    return {"service": "db", "do": [*psql, data["change"]], "undo": [*psql, data["undo"]]}


def opened(root: Path, rows: Sequence[str], command: str) -> None:
    """The first run of a held-out row is its opening (SPEC 11.7)."""
    text = (root / "LOG.md").read_text(encoding="utf-8")
    day = datetime.now(UTC).date().isoformat()
    for row in rows:
        if any(x.startswith("OPENED") and f"set: {row} " in x for x in text.splitlines()):
            continue
        line = (
            f"OPENED   {day}  set: {row}  hash of rules and engine: {digest(root)}"
            f"  by command: {command}"
        )
        with (root / "LOG.md").open("a", encoding="utf-8") as file:
            file.write(f"\n{line}\n")


def main(argv: Sequence[str] | None = None, root: Path = ROOT) -> int:
    parser = argparse.ArgumentParser(prog="python -m harness.heldout")
    parser.add_argument("what", choices=("ready",))
    parser.add_argument("row")
    args = parser.parse_args(argv)
    if not re.fullmatch(r"C0[1-9]\.H", args.row):
        print("a held-out row is named like C01.H", file=sys.stderr)
        return 2
    problems = why_closed(root, set_of(args.row))
    for line in problems:
        print(line, file=sys.stderr)
    return REFUSED if problems else 0


if __name__ == "__main__":
    sys.exit(main())
