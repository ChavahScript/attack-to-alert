"""The mechanics of the held-out sets: input out, hashes in, files in, read, open (GOVERNANCE 7).

    python -m tools.heldout export rows ../heldout-rows     the folder of a separate session
    python -m tools.heldout hash rows ../heldout-rows       hashes first, after the start tag
    python -m tools.heldout deliver rows ../heldout-rows --record ../rows.session
    python -m tools.heldout read rows                       the owner, at a terminal
    python -m tools.heldout status

Sets: `rows` (six rows), `f5` (three), `outside` (O1). A session gets the exported folder and
nothing else, writes into its `out/`, and is told by its brief what to write. Nothing here prints
the content of a file except `read`, which only answers at a terminal. Exit code 77: too early, or
not as hashed.
"""

from __future__ import annotations

import argparse
import ast
import io
import json
import os
import subprocess
import sys
import tarfile
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path

from harness import heldout
from harness.gate import at_terminal
from harness.heldout import REFUSED, ROOT, SETS, NotUsable
from payables.seed import PEOPLE
from scenarios.model import InvalidScenario
from scenarios.outside import parse as parse_list

# The running system and nothing else: no test, rule, engine, check, weakness, attack or document.
TREE = ("payables", "migrations", "idp", "collector", "respond", "lab", "roe", "pyproject.toml",
        "uv.lock", ".python-version", ".github/workflows/scan.yml")  # fmt: skip
CONTROLS = ("c03", "c04", "c07")
# SPEC 11.6: the hashes of the outside attacks are committed before the release that freezes the
# rules, so the list must be in that tag. The rows only need theirs after the start tag.
HASHED_BEFORE = {"outside": "rules-freeze-1"}
OPENAPI = (
    "import json; from pathlib import Path; from payables.app import create_app;"
    "from assurance.inventory import _no_deps;"
    "print(json.dumps(create_app(_no_deps()).openapi(), indent=1))"
)


class TooEarly(Exception):
    """A tag, a hash list or a reading is missing. Exit code 77."""


def today() -> str:
    return datetime.now(UTC).date().isoformat()


def log(line: str, root: Path) -> None:
    with (root / "LOG.md").open("a", encoding="utf-8") as file:
        file.write(f"\n{line}\n")


def outside_of(root: Path, folder: Path) -> Path:
    """The session's folder: never inside the repository, which the session must not see."""
    path = folder.resolve()
    if path == root.resolve() or root.resolve() in path.parents:
        raise ValueError("the folder of a session lies outside the repository")
    return path


# export -------------------------------------------------------------------------------------------


def export(root: Path, which: str, folder: Path) -> str:
    """Make the session's folder. The hash of everything in it is what LOG.md gets."""
    it = SETS[which]
    if not heldout.has_tag(root, it.starts_after):
        raise TooEarly(f"{which}: starts after the tag {it.starts_after}")
    target = outside_of(root, folder)
    if target.exists() and any(target.iterdir()):
        raise ValueError(f"{target.name} is not empty")
    (target / "out").mkdir(parents=True)
    brief = root / "gov" / "briefs" / f"{which}.md"
    (target / "BRIEF.md").write_bytes(brief.read_bytes())
    (target / "openapi.json").write_text(openapi(root), encoding="utf-8")
    if which == "outside":
        people = "".join(f"{p.id}  {', '.join(p.roles)}\n" for p in PEOPLE)
        (target / "PEOPLE.txt").write_text(people, encoding="ascii")
    else:
        (target / "CONTROLS.txt").write_text(sentences(root), encoding="utf-8")
        unpack(root, it.starts_after, TREE, target / "tree")
    if which == "f5":
        for name in CONTROLS:
            path = f"assurance/checks/{name}.py"
            source = heldout.git(root, "show", f"{it.starts_after}:{path}").stdout
            (target / "check" / path).parent.mkdir(parents=True, exist_ok=True)
            (target / "check" / path).write_text(without_planted(source), encoding="utf-8")
    manifest = "".join(
        f"{heldout.sha256(p.read_bytes())}  {p.relative_to(target).as_posix()}\n"
        for p in sorted(target.rglob("*")) if p.is_file()
    )  # fmt: skip
    (target / "INPUT.sha256").write_text(manifest, encoding="utf-8")
    return heldout.sha256(manifest.encode())


def openapi(root: Path) -> str:
    done = subprocess.run(
        [sys.executable, "-c", OPENAPI], cwd=root, capture_output=True, text=True, check=True,
        env={**os.environ, "PYTHONPATH": str(root)},
    )  # fmt: skip
    return done.stdout


def sentences(root: Path) -> str:
    """The nine control sentences and the class names, from CONTROLS sections 1 and 2."""
    text = (root / "docs" / "CONTROLS.md").read_text(encoding="utf-8")
    classes = text.partition("Classes of failure:")[2].partition("## 2.")[0].strip()
    table = text.partition("## 2. The nine controls")[2].strip().partition("\n\n")[0]
    rows = [r.split("|")[1:3] for r in table.splitlines() if r.startswith("| C0")]
    if len(rows) != 9:
        raise ValueError("docs/CONTROLS.md: nine controls expected")
    lines = [f"{name.strip()}  {sentence.strip()}" for name, sentence in rows]
    return classes + "\n\n" + "\n".join(lines) + "\n"


def unpack(root: Path, tag: str, paths: Sequence[str], target: Path) -> None:
    data = subprocess.run(
        ["git", "-C", str(root), "archive", "--format=tar", tag, "--", *paths], check=True,
        capture_output=True,
    ).stdout  # fmt: skip
    with tarfile.open(fileobj=io.BytesIO(data)) as tar:
        tar.extractall(target, filter="data")


def without_planted(source: str) -> str:
    """A check file whose planted bad cases are left out, so that they cannot be written around."""
    lines = source.splitlines(keepends=True)
    cut = [
        n for n in ast.parse(source).body
        if isinstance(n, ast.FunctionDef) and n.name.startswith("planted")
    ]  # fmt: skip
    if not cut:
        raise ValueError("no planted bad case to leave out")
    for node in reversed(cut):
        assert node.end_lineno is not None
        head = lines[node.lineno - 1 : node.body[0].lineno - 1]
        lines[node.lineno - 1 : node.end_lineno] = [*head, "    ...  # left out\n"]
    return "".join(lines)


# hash, deliver, read ------------------------------------------------------------------------------


def hash_first(root: Path, which: str, folder: Path) -> str:
    """Hashes of the files of a session, into the repository. The files stay where they are."""
    it, target = SETS[which], outside_of(root, folder) / "out"
    if not heldout.has_tag(root, it.starts_after):
        raise TooEarly(f"{which}: hashes come after the tag {it.starts_after}")
    if which != "f5" and heldout.has_tag(root, it.opens_after):
        raise TooEarly(f"{which}: hashes come before the tag {it.opens_after}")
    if (root / it.hashes).exists():
        raise ValueError(f"{it.hashes} exists: hashes are given once")
    found = sorted(p.name for p in target.iterdir())
    if found != sorted(it.names):
        raise ValueError(f"out/ holds {found}, expected {sorted(it.names)}")
    text = "".join(f"{heldout.sha256((target / n).read_bytes())}  {n}\n" for n in it.names)
    (root / it.hashes).write_text(text, encoding="ascii")
    log(f"HELDOUT  {today()}  set: {which}  hashes: {it.hashes}  session record hash: later", root)
    return text


def deliver(root: Path, which: str, folder: Path, record: Path) -> list[str]:
    """Copy the files in, after the freeze. What has not the fixed form is said, and stays a row."""
    it, source = SETS[which], outside_of(root, folder) / "out"
    if problems := heldout.changed_since(root, it.opens_after):
        raise TooEarly("; ".join(problems))
    if heldout.git(root, "ls-files", "--error-unmatch", it.hashes).returncode:
        raise TooEarly(f"{it.hashes} is not committed")
    if heldout.git(root, "diff", "--quiet", "HEAD", "--", it.hashes).returncode:
        raise TooEarly(f"{it.hashes} is not as committed")
    if (tag := HASHED_BEFORE.get(which)) and (
        heldout.git(root, "cat-file", "-e", f"{tag}:{it.hashes}").returncode
        or heldout.git(root, "diff", "--quiet", tag, "--", it.hashes).returncode
    ):
        raise TooEarly(f"{it.hashes} is not the list that {tag} holds: hashes come first")
    hashes = heldout.listed((root / it.hashes).read_text(encoding="ascii"), it.names)
    for name, value in hashes.items():
        if heldout.sha256((source / name).read_bytes()) != value:
            raise TooEarly(f"{name} has another hash than the committed one")
    target = root / it.folder
    target.mkdir(parents=True, exist_ok=True)
    notes = []
    for name in it.names:
        (target / name).write_bytes((source / name).read_bytes())
        try:
            unpack_row(root, which, name)
        except (NotUsable, InvalidScenario, UnicodeDecodeError) as error:
            notes.append(f"not usable: {error}")
    value = heldout.sha256(record.read_bytes())
    log(f"HELDOUT  {today()}  set: {which}  delivered  session record hash: {value}", root)
    return notes


def unpack_row(root: Path, which: str, name: str) -> None:
    """Check the form of one delivered file; a patch is also written beside it, and tried."""
    text = (root / SETS[which].folder / name).read_text(encoding="utf-8")
    if which == "outside":
        parse_list(text)
        return
    data = heldout.parse(name, text)
    if data["kind"] in ("patch", "check"):
        path = heldout.patch_path(root, name.removesuffix(".yaml"))
        path.write_text(data["change"], encoding="utf-8")
        done = heldout.git(root, "apply", "--check", str(path))
        if done.returncode:
            path.unlink()
            raise NotUsable(f"{name}: does not apply: {done.stderr.strip()[:200]}")


def read(root: Path, which: str) -> int:
    """Show every file to the owner and take the answer from the terminal only."""
    if not at_terminal():
        print("the owner reads, at a terminal", file=sys.stderr)
        return 75
    it = SETS[which]
    with open("/dev/tty", "r+", encoding="utf-8") as tty:
        for name in it.names:
            path = root / it.folder / name
            tty.write(f"\n===== {name} =====\n{path.read_text(encoding='utf-8')}\n")
            tty.write("Read every line, and nothing in it does more than it says: yes or no? ")
            tty.flush()
            if tty.readline().strip() != "yes":
                tty.write("not marked as read\n")
                return REFUSED
        mark = root / it.folder / f"{which}.read"
        mark.write_text(heldout.list_hash(root, which) + "\n", encoding="ascii")
    log(f"HELDOUT  {today()}  set: {which}  read line by line by the owner", root)
    return 0


def status(root: Path) -> None:
    for which, it in SETS.items():
        for tag in dict.fromkeys((it.starts_after, it.opens_after)):
            state = "is there" if heldout.has_tag(root, tag) else "does not exist yet"
            print(f"{which}: the tag {tag} {state}")
        for line in heldout.why_closed(root, which) or ["may be used"]:
            print(f"{which}: {line}")
    print(json.dumps({k: sorted(v) for k, v in heldout.delivered(root).items()}))


def main(argv: Sequence[str] | None = None, root: Path = ROOT) -> int:
    parser = argparse.ArgumentParser(prog="python -m tools.heldout", description=__doc__)
    parser.add_argument("what", choices=("export", "hash", "deliver", "read", "status"))
    parser.add_argument("set", nargs="?", choices=tuple(SETS))
    parser.add_argument("folder", nargs="?", type=Path)
    parser.add_argument("--record", type=Path, help="the saved record of the session")
    args = parser.parse_args(argv)
    if args.what == "status":
        status(root)
        return 0
    if args.set is None or (args.what != "read" and args.folder is None):
        parser.error("a set and a folder, please")
    try:
        if args.what == "export":
            value = export(root, args.set, args.folder)
            print(f"{args.set}: folder made, input {value}")
        elif args.what == "hash":
            print(hash_first(root, args.set, args.folder), end="")
        elif args.what == "deliver":
            if args.record is None or not args.record.is_file():
                parser.error("--record is the saved record of the session")
            for note in deliver(root, args.set, args.folder, args.record):
                print(note)
            print(f"delivered: {len(SETS[args.set].names)} files, not read by the owner yet")
        else:
            return read(root, args.set)
    except TooEarly as error:
        print(f"refused: {error}", file=sys.stderr)
        return REFUSED
    except (ValueError, OSError) as error:
        print(error, file=sys.stderr)
        return 65
    return 0


if __name__ == "__main__":
    sys.exit(main())
