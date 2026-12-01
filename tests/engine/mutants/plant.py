"""Plants the 13 engine mutants of docs/TESTING.md section 6, one line each, as patches.

    uv run python -m tests.engine.mutants.plant      about two minutes

Each mutant is described by what it must do: which of the streams of `probe.py` change, and which do
not. The search tries every small edit of the engine's files (a comparison turned, `min` for `max`,
a statement left out, ...) and keeps the first edit with exactly that behaviour. So the patches need
no knowledge of how the engine is written, and they are planted again when it changes.
"""

from __future__ import annotations

import ast
import difflib
import json
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Callable, Iterator, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
FOLDERS = ("engine", "evalkit", "payables", "migrations", "rules")
FILES = ("pyproject.toml", "tests/conftest.py", "tests/support.py")
Shown = dict[str, Any]


def copy_tree(to: Path) -> Path:
    """What the engine's tests need, in a folder of its own."""
    skip = shutil.ignore_patterns("__pycache__", "semgrep", "passwords*")
    for folder in (*FOLDERS, "tests/engine", "tests/rules"):
        shutil.copytree(ROOT / folder, to / folder, ignore=skip)
    for file in FILES:
        shutil.copy(ROOT / file, to / file)
    return to


def probe(tree: Path) -> Shown | None:
    """The answers of this tree; None if it does not run."""
    try:
        done = subprocess.run(
            [sys.executable, "-B", "-m", "tests.engine.mutants.probe"],
            cwd=tree,
            capture_output=True,
            timeout=20,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return None
    return json.loads(done.stdout) if done.returncode == 0 else None


# --------------------------------------------------------------------------------- small edits


@dataclass(frozen=True)
class Edit:
    file: str
    line: int
    old: str
    new: str

    def apply(self, text: str) -> str:
        lines = text.splitlines(keepends=True)
        lines[self.line - 1] = self.new
        return "".join(lines)


COMPARE = {ast.Lt: "<=", ast.LtE: "<", ast.Gt: ">=", ast.GtE: ">"}
COMPARE |= {ast.Eq: "!=", ast.NotEq: "==", ast.Is: "is not", ast.IsNot: "is"}
COMPARE |= {ast.In: "not in", ast.NotIn: "in"}
NAMES = {"min": "max", "max": "min", "bisect_left": "bisect_right", "bisect_right": "bisect_left"}


def edits(file: str, text: str) -> Iterator[Edit]:
    lines = text.splitlines(keepends=True)
    for node in ast.walk(ast.parse(text)):
        line = getattr(node, "lineno", 0)
        if not line or node.lineno != node.end_lineno:
            continue
        old = lines[line - 1]
        raw = old.encode()
        for start, end, new in _spans(node, raw):
            changed = (raw[:start] + new.encode() + raw[end:]).decode()
            if changed != old:
                yield Edit(file, line, old, changed)


def _spans(node: Any, raw: bytes) -> Iterator[tuple[int, int, str]]:
    start, end = node.col_offset, node.end_col_offset
    source = raw[start:end].decode()
    if isinstance(node, ast.Compare) and len(node.ops) >= 1:
        left = node.left
        for op, right in zip(node.ops, node.comparators, strict=True):
            swap = COMPARE.get(type(op))
            if swap:
                yield left.end_col_offset, right.col_offset, f" {swap} "
            left = right
    elif isinstance(node, ast.Name) and node.id in NAMES:
        yield start, end, NAMES[node.id]
    elif isinstance(node, ast.Constant) and isinstance(node.value, bool):
        yield start, end, str(not node.value)
    elif isinstance(node, ast.Constant) and isinstance(node.value, int):
        yield start, end, str(node.value + 1)
        yield start, end, str(node.value - 1)
    elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add | ast.Sub):
        yield start, end, raw[start : node.left.end_col_offset].decode()
        sign = "-" if isinstance(node.op, ast.Add) else "+"
        yield node.left.end_col_offset, node.right.col_offset, f" {sign} "
    elif isinstance(node, ast.BoolOp):
        for value in node.values:
            yield start, end, raw[value.col_offset : value.end_col_offset].decode()
    elif isinstance(node, ast.Call) and node.args:
        first = node.args[0]
        yield start, end, raw[first.col_offset : first.end_col_offset].decode()
    elif isinstance(node, ast.Expr | ast.AugAssign | ast.Continue | ast.Return | ast.Break):
        yield start, end, "pass"
    elif isinstance(node, ast.Assign):
        yield (
            node.value.col_offset,
            node.value.end_col_offset,
            "(" + raw[node.value.col_offset : node.value.end_col_offset].decode() + ") // 2",
        )
        yield (
            node.value.col_offset,
            node.value.end_col_offset,
            raw[node.value.col_offset : node.value.end_col_offset].decode() + "[:1]",
        )
    elif isinstance(node, ast.IfExp):
        yield start, end, raw[node.body.col_offset : node.body.end_col_offset].decode()
        yield start, end, raw[node.orelse.col_offset : node.orelse.end_col_offset].decode()
    test = getattr(node, "test", None)
    if test is not None and test.lineno == test.end_lineno and not isinstance(node, ast.IfExp):
        yield test.col_offset, test.end_col_offset, "False"
        yield test.col_offset, test.end_col_offset, "True"
    if isinstance(node, ast.Call) and source.startswith("watermark("):
        yield node.args[-1].col_offset, node.args[-1].end_col_offset, 'float("-inf")'


def blocks(file: str, text: str) -> Iterator[Edit]:
    """`if` and comprehension conditions whose statement spans several lines."""
    lines = text.splitlines(keepends=True)
    for node in ast.walk(ast.parse(text)):
        tests = [getattr(node, "test", None), *getattr(node, "ifs", [])]
        for test in tests:
            if test is None or test.lineno != test.end_lineno:
                continue
            old = lines[test.lineno - 1]
            raw = old.encode()
            for word in ("False", "True"):
                new = raw[: test.col_offset] + word.encode() + raw[test.end_col_offset :]
                yield Edit(file, test.lineno, old, new.decode())


# ----------------------------------------------------------------------- what each mutant must do


def final(s: Shown, name: str) -> list[int]:
    return list(s[name]["points"])


def same(s: Shown, good: Shown, *names: str) -> bool:
    return all(s[n]["points"] == good[n]["points"] for n in names)


def kept(s: Shown, good: Shown, *but: str) -> bool:
    """Every stream outside `but` has the final points of the engine as it is."""
    return all(s[n]["points"] == good[n]["points"] for n in good if n not in but)


def open_kinds(s: Shown, name: str, step: int) -> list[str]:
    return [c[0] for c in s[name]["stream"][step]]


def marked(s: Shown, good: Shown) -> bool:
    """The watermark is the one of the engine as it is, in every stream."""
    return all(s[n]["watermark"] == good[n]["watermark"] for n in good if n != "FUTURE")


ABOUT_THE_WATERMARK = ("M05", "M06")
MUTANTS: list[tuple[str, str, Callable[[Shown, Shown], bool]]] = [
    (
        "M01-window-open-at-the-left",
        "an event exactly W before is not counted",
        lambda s, g: final(s, "L60") == [] and same(s, g, "L59", "TIE", "TIE3", "THREE", "ONE"),
    ),
    (
        "M02-window-open-at-the-right",
        "events at the time of the firing point itself are not counted",
        lambda s, g: final(s, "TIE") == [] and final(s, "TIE3") == [] and final(s, "THREE") == [20],
    ),
    (
        "M03-threshold-greater-than",
        "one event more than the threshold is needed",
        lambda s, g: (
            final(s, "TIE") == [] and final(s, "TIE3") == [10] and final(s, "THREE") == [20]
        ),
    ),
    (
        "M04-no-duplicate-check",
        "the same uid again counts again",
        lambda s, g: final(s, "DX07") == [30] and kept(s, g, "DX07"),
    ),
    (
        "M05-watermark-moves-back",
        "a source that comes back with old events pulls the watermark back",
        lambda s, g: (
            s["BACK"]["watermark"] == "36000"
            and g["BACK"]["watermark"] == "95000"
            and s["BOTH"]["watermark"] == g["BOTH"]["watermark"]
            and kept(s, g, "BACK")
        ),
    ),
    (
        "M06-watermark-of-one-source-only",
        "the watermark follows one source and not the smallest",
        lambda s, g: s["BOTH"]["watermark"] == "95000" and kept(s, g, "BOTH", "BACK"),
    ),
    (
        "M07-absence-decides-at-equality",
        "absence is decided when the watermark equals the time",
        lambda s, g: (
            open_kinds(s, "DX18", 1) == ["OPEN"]
            and open_kinds(s, "DX18", 0) == open_kinds(g, "DX18", 1) == []
        ),
    ),
    (
        "M08-late-events-leave-no-mark",
        "a late event does not mark its group dirty",
        lambda s, g: (
            final(s, "DX06") == []
            and final(s, "DX28") == [500]
            and final(s, "DX33") == [10]
            and same(s, g, "DX05", "DX26", "CAP", "DX01")
        ),
    ),
    (
        "M09-ties-out-of-order",
        "steps with the same time are not in order",
        lambda s, g: final(s, "DX10") == [] and same(s, g, "STEPS", "DX13a", "DX12"),
    ),
    (
        "M10-episode-gap-half",
        "firing points more than half a window apart form two episodes",
        lambda s, g: (
            kept(s, g)
            and s["DX14"]["episodes"] == [[10, 10], [65, 70], [200, 200]]
            and s["DX29"]["episodes"] == [[0, 0], [600, 600], [1201, 1201]]
        ),
    ),
    (
        "M11-merge-keeps-the-younger-id",
        "a merge keeps the younger alert",
        lambda s, g: kept(s, g) and s["DX15"]["merges"] == [["R99-000002", "R99-000001"]],
    ),
    (
        "M12-future-events-accepted",
        "events from the future are taken",
        lambda s, g: final(s, "FUTURE") == [110] and kept(s, g, "FUTURE"),
    ),
    (
        "M13-nokey-under-an-empty-key",
        "events without a key share the empty group",
        lambda s, g: final(s, "DX24") == [4] and kept(s, g, "DX24"),
    ),
]


def patch(edit: Edit) -> str:
    text = (ROOT / edit.file).read_text(encoding="utf-8")
    before, after = (t.splitlines(keepends=True) for t in (text, edit.apply(text)))
    return "".join(difflib.unified_diff(before, after, f"a/{edit.file}", f"b/{edit.file}"))


def search(folder: Path, wanted: Sequence[Edit]) -> dict[str, Edit]:
    good = probe(copy_tree(folder / "good"))
    assert good is not None, "the engine as it is does not run"

    def attempt(job: tuple[int, Edit]) -> tuple[Edit, Shown | None]:
        number, edit = job
        tree = copy_tree(folder / f"t{number}")
        target = tree / edit.file
        target.write_text(edit.apply(target.read_text(encoding="utf-8")), encoding="utf-8")
        try:
            return edit, probe(tree)
        finally:
            shutil.rmtree(tree)

    found: dict[str, Edit] = {}
    with ThreadPoolExecutor(4) as pool:
        for edit, shown in pool.map(attempt, enumerate(wanted)):
            for name, _, behaves in MUTANTS if shown is not None else ():
                about = name.startswith(ABOUT_THE_WATERMARK)
                if name not in found and (about or marked(shown, good)) and behaves(shown, good):
                    found[name] = edit
    return found


def plant() -> int:
    wanted: list[Edit] = []
    for file in ("window", "absence", "store", "run"):
        text = (ROOT / "engine" / f"{file}.py").read_text(encoding="utf-8")
        path = f"engine/{file}.py"
        wanted += dict.fromkeys([*edits(path, text), *blocks(path, text)])
    with tempfile.TemporaryDirectory() as folder:
        found = search(Path(folder), wanted)
    print(f"{len(wanted)} small edits tried")
    for old in HERE.glob("M*.patch"):
        old.unlink()
    for name, what, _ in MUTANTS:
        if name in found:
            (HERE / f"{name}.patch").write_text(f"{what}\n\n{patch(found[name])}", encoding="utf-8")
        print(f"{name}: {found[name].file if name in found else 'no small edit does this'}")
    return 0 if len(found) == len(MUTANTS) else 1


if __name__ == "__main__":
    sys.exit(plant())
