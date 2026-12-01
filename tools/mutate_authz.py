"""`make mutants`: generated mutants of the authorization module (SPEC 7.7).

    uv run python -m tools.mutate_authz [--jobs 4] [--out results/mutants.md] [--list]

One small change at a time: a guard is dropped, a comparison or a truth value is flipped, a member
is removed from or a role added to a set, a text is replaced. Each mutant is put into a temporary
copy of the few files it needs, and the tests of `tests/authz` and the exhaustive check run there,
in process and without a database. The copy is deleted. A mutant is killed when one of these tests
fails; a run that does not end counts as killed and is listed.

Exit code 0 when every mutant is killed or its survival is explained below, else 1.
"""

from __future__ import annotations

import argparse
import ast
import copy
import os
import shutil
import subprocess
import sys
import tempfile
import warnings
from collections import Counter
from collections.abc import Iterator, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MODULE = Path("payables") / "authz.py"
FILES = ("pyproject.toml", "payables", "migrations", "tests/conftest.py", "tests/support.py")
TESTS = ("tests/security/allow_table.py", "tests/security/test_exhaustive.py", "tests/authz")
RUN = ("tests/security/test_exhaustive.py", "tests/authz")
TIMEOUT = 300
ROLES = ("clerk", "approver", "admin", "auditor")
KILLED, TIMED_OUT, SURVIVED = "killed", "killed (did not end)", "survived"

# Survivors, by `Mutant.key`, and why no test can tell them from the original.
_NO_SUCH_NAME = (
    "The texts differ only in which name stands for nobody. No role and no action has it, and a "
    "caller without a name was refused before."
)
EXPLAINED: dict[str, str] = {
    "_set: text replaced: '' -> 'mutant'": _NO_SUCH_NAME,
    "_set: member removed: {''} -> set()": _NO_SUCH_NAME,
    "_set: left operand only: frozenset({unknown}) - {''} -> frozenset({unknown})": _NO_SUCH_NAME,
    "_set: left operand only: frozenset | set -> frozenset": (
        "Only a plain set is treated differently, and it becomes a refusal. The interface of "
        "SPEC 7.1 has frozensets, so no test may ask for either answer."
    ),
}

FLIP: dict[type[ast.cmpop], type[ast.cmpop]] = {
    ast.Eq: ast.NotEq,
    ast.NotEq: ast.Eq,
    ast.In: ast.NotIn,
    ast.NotIn: ast.In,
    ast.Is: ast.IsNot,
    ast.IsNot: ast.Is,
    ast.Lt: ast.GtE,
    ast.GtE: ast.Lt,
    ast.Gt: ast.LtE,
    ast.LtE: ast.Gt,
}


@dataclass(frozen=True)
class Mutant:
    kind: str
    where: str  # the function or class it stands in
    line: int
    before: str
    after: str
    source: str

    @property
    def key(self) -> str:
        return f"{self.where}: {self.kind}: {self.before} -> {self.after}"


def _short(text: str) -> str:
    flat = " ".join(text.split())
    return flat if len(flat) <= 100 else flat[:97] + "..."


def _skipped(tree: ast.Module) -> set[int]:
    """Nodes that decide nothing: annotations, imports and documentation texts."""
    out: set[int] = set()
    for node in ast.walk(tree):
        parts: list[ast.AST | None] = []
        if isinstance(node, ast.AnnAssign | ast.arg):
            parts.append(node.annotation)
        elif isinstance(node, ast.FunctionDef):
            parts += [node.returns, *node.decorator_list]
        elif isinstance(node, ast.ClassDef):
            parts += node.decorator_list
        elif isinstance(node, ast.Import | ast.ImportFrom):
            parts.append(node)
        if isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant):
            parts.append(node)
        for part in parts:
            if part is not None:
                out |= {id(n) for n in ast.walk(part)}
    return out


def _where(tree: ast.Module) -> dict[int, str]:
    out: dict[int, str] = {}
    for node in ast.walk(tree):  # from the outside to the inside: the innermost name stays
        if isinstance(node, ast.FunctionDef | ast.ClassDef):
            out |= {id(n): node.name for n in ast.walk(node)}
    return out


Place = tuple[str, int | None]


def _children(node: ast.AST) -> Iterator[tuple[Place, ast.AST]]:
    for name, value in ast.iter_fields(node):
        if isinstance(value, ast.AST):
            yield (name, None), value
        elif isinstance(value, list):
            for index, item in enumerate(value):
                if isinstance(item, ast.AST):
                    yield (name, index), item


def _changes(node: ast.AST) -> Iterator[tuple[str, ast.AST]]:
    """Replacements of one node, by kind."""
    if isinstance(node, ast.If):
        if not node.orelse:
            yield "guard dropped", ast.copy_location(ast.Pass(), node)
        for value in (True, False):
            yield f"condition is {value}", _with(node, test=ast.Constant(value))
    elif isinstance(node, ast.IfExp):
        yield "condition is True", node.body
        yield "condition is False", node.orelse
    elif isinstance(node, ast.Compare):
        for index, operator in enumerate(node.ops):
            ops = [*node.ops]
            ops[index] = FLIP[type(operator)]()
            yield "comparison flipped", _with(node, ops=ops)
    elif isinstance(node, ast.BoolOp):
        other = ast.Or() if isinstance(node.op, ast.And) else ast.And()
        yield "and/or flipped", _with(node, op=other)
        for index in range(len(node.values)):
            rest = [v for i, v in enumerate(node.values) if i != index]
            yield "operand dropped", rest[0] if len(rest) == 1 else ast.BoolOp(node.op, rest)
    elif isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
        yield "not dropped", node.operand
    elif isinstance(node, ast.BinOp):
        yield "left operand only", node.left
        yield "right operand only", node.right
    elif isinstance(node, ast.Set | ast.List | ast.Tuple):
        yield from _members(node)
    elif isinstance(node, ast.Dict):
        for index in range(len(node.keys)):
            keys, values = [*node.keys], [*node.values]
            del keys[index], values[index]
            yield "entry removed", _with(node, keys=keys, values=values)
    elif isinstance(node, ast.Constant):
        yield from _constants(node)
    elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
        for one, two in (("all", "any"), ("any", "all")):
            if node.func.id == one:
                yield "all/any flipped", _with(node, func=ast.Name(two, ast.Load()))


def _with(node: ast.AST, **fields: object) -> ast.AST:
    changed = copy.copy(node)
    for name, value in fields.items():
        setattr(changed, name, value)
    return changed


def _members(node: ast.Set | ast.List | ast.Tuple) -> Iterator[tuple[str, ast.AST]]:
    for index in range(len(node.elts)):
        rest = [e for i, e in enumerate(node.elts) if i != index]
        if rest or not isinstance(node, ast.Set):
            yield "member removed", _with(node, elts=rest)
        else:
            yield "member removed", ast.Call(ast.Name("set", ast.Load()), [], [])
    texts = [e.value for e in node.elts if isinstance(e, ast.Constant)]
    if texts and len(texts) == len(node.elts) and set(texts) <= set(ROLES):
        for role in ROLES:
            if role not in texts:
                yield "role added", _with(node, elts=[*node.elts, ast.Constant(role)])


def _constants(node: ast.Constant) -> Iterator[tuple[str, ast.AST]]:
    if isinstance(node.value, bool):
        yield "truth value flipped", ast.Constant(not node.value)
    elif isinstance(node.value, str):
        if node.value != "":
            yield "text emptied", ast.Constant("")
        yield "text replaced", ast.Constant("mutant")
        if node.value in ROLES:
            for role in ROLES:
                if role != node.value:
                    yield "role replaced", ast.Constant(role)
    elif node.value is None:
        yield "None replaced", ast.Constant("mutant")


def mutants(source: str) -> list[Mutant]:
    tree = ast.parse(source)
    skipped = _skipped(tree)
    found: dict[str, Mutant] = {}
    original = ast.unparse(tree)
    where = _where(tree)
    for parent in list(ast.walk(tree)):
        for (name, index), node in list(_children(parent)):
            if id(node) in skipped:
                continue
            for kind, changed in _changes(node):
                _put(parent, name, index, changed)
                try:
                    text = ast.unparse(ast.fix_missing_locations(tree))
                finally:
                    _put(parent, name, index, node)
                if text == original or text in found:
                    continue
                try:
                    with warnings.catch_warnings(action="ignore", category=SyntaxWarning):
                        compile(text, "mutant", "exec")
                except SyntaxError:
                    continue
                found[text] = Mutant(
                    kind,
                    where.get(id(node), "module"),
                    getattr(node, "lineno", 0),
                    _short(ast.unparse(node)),
                    _short(ast.unparse(changed)),
                    text,
                )
    assert ast.unparse(tree) == original
    return sorted(found.values(), key=lambda m: (m.line, m.kind, m.after))


def _put(parent: ast.AST, name: str, index: int | None, value: ast.AST) -> None:
    if index is None:
        setattr(parent, name, value)
    else:
        getattr(parent, name)[index] = value


def _copy(target: Path) -> None:
    for name in (*FILES, *TESTS):
        source, place = ROOT / name, target / name
        place.parent.mkdir(parents=True, exist_ok=True)
        if source.is_dir():
            shutil.copytree(source, place, ignore=shutil.ignore_patterns("__pycache__"))
        else:
            shutil.copy(source, place)


def run(source: str) -> tuple[str, str]:
    """Verdict and the first test that failed."""
    with tempfile.TemporaryDirectory(prefix="a2a-mutant-") as name:
        tree = Path(name)
        _copy(tree)
        (tree / MODULE).write_text(source)
        command = [sys.executable, "-m", "pytest", "-q", "-x", "--tb=no", "--no-header", "-rfE"]
        try:
            done = subprocess.run(
                [*command, "-p", "no:cacheprovider", "--hypothesis-profile=ci", *RUN],
                cwd=tree,
                env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
                capture_output=True,
                text=True,
                timeout=TIMEOUT,
                check=False,
            )
        except subprocess.TimeoutExpired:
            return TIMED_OUT, ""
    if done.returncode == 0:
        return SURVIVED, ""
    for line in done.stdout.splitlines():
        if line.startswith(("FAILED ", "ERROR ")):
            return KILLED, line.split()[1].partition("[")[0].rpartition("/")[2]
    raise RuntimeError(f"a run without a result: {done.stdout[-500:]}{done.stderr[-500:]}")


def report(results: Sequence[tuple[Mutant, str, str]]) -> str:
    killed = [r for r in results if r[1] != SURVIVED]
    survivors = [r for r in results if r[1] == SURVIVED]
    lines = [
        "# Generated mutants of the authorization module",
        "",
        "Made by `make mutants` (`tools/mutate_authz.py`, SPEC 7.7). Not edited by hand.",
        "",
        f"{len(results)} mutants, {len(killed)} killed, {len(survivors)} survived, of which "
        f"{sum(m.key in EXPLAINED for m, _, _ in survivors)} are explained below.",
        "",
        "| Kind | Mutants | Killed |",
        "|---|---|---|",
    ]
    kinds = Counter(m.kind for m, _, _ in results)
    dead = Counter(m.kind for m, _, _ in killed)
    lines += [f"| {kind} | {count} | {dead[kind]} |" for kind, count in sorted(kinds.items())]
    lines += ["", "| First test that failed | Mutants |", "|---|---|"]
    first = Counter(test for _, _, test in killed)
    lines += [f"| `{test}` | {count} |" for test, count in first.most_common()]
    lines += ["", "## Survivors", ""]
    if not survivors:
        lines.append("None.")
    for mutant, _, _ in survivors:
        why = EXPLAINED.get(mutant.key, "NOT EXPLAINED")
        change = f"`{mutant.before}` becomes `{mutant.after}`"
        lines.append(f"- `{mutant.where}`, {mutant.kind}: {change}. {why}")
    return "\n".join(lines) + "\n"


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generated mutants of payables/authz.py.")
    parser.add_argument("--jobs", type=int, default=4)
    parser.add_argument("--out", type=Path, default=ROOT / "results" / "mutants.md")
    parser.add_argument("--list", action="store_true", help="count the mutants and run nothing")
    args = parser.parse_args(argv)
    source = (ROOT / MODULE).read_text()
    made = mutants(source)
    print(f"{len(made)} mutants")
    if args.list:
        return 0
    if run(ast.unparse(ast.parse(source)))[0] != SURVIVED:
        print("the tests fail without a mutant: nothing can be said", file=sys.stderr)
        return 1
    with ThreadPoolExecutor(args.jobs) as pool:
        verdicts = list(pool.map(lambda m: run(m.source), made))
    results = [(m, *v) for m, v in zip(made, verdicts, strict=True)]
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(report(results))
    survivors = [m for m, verdict, _ in results if verdict == SURVIVED]
    open_ones = [m for m in survivors if m.key not in EXPLAINED]
    print(f"{len(made) - len(survivors)} killed, {len(survivors)} survived")
    for mutant in open_ones:
        print(f"not explained, line {mutant.line}: {mutant.key}")
    return 1 if open_ones else 0


if __name__ == "__main__":
    sys.exit(main())
