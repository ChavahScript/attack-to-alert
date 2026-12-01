"""The condition of a rule, over the names of its selections (SPEC 10.3). Pure.

either  := both ("or" both)*          both := negated ("and" negated)*
negated := "not" negated | "(" either ")" | ("1" | "all") "of" ("them" | pattern) | name
"""

from __future__ import annotations

import re
from collections.abc import Callable, Collection, Mapping
from dataclasses import dataclass

from engine.match import LoadError

_NAME = re.compile(r"(?!(or|and|not|of|them|all)$)[A-Za-z_][A-Za-z0-9_-]*")


@dataclass(frozen=True)
class Node:
    op: str  # or, and, not, name
    name: str = ""
    parts: tuple[Node, ...] = ()


def parse(text: str, names: Collection[str]) -> Node:
    bad = [n for n in names if not _NAME.fullmatch(n)]
    if not isinstance(text, str) or bad:
        raise LoadError(f"a condition is one text over good names: {text!r}, bad: {bad}")
    words = ["", *reversed(re.findall(r"[()]|[^\s()]+", text))]  # the next word is the last one
    node = _either(words, names)
    if words != [""]:
        raise LoadError(f"not expected in {text!r}: {words[-1]!r}")
    return node


def evaluate(node: Node, truth: Mapping[str, bool]) -> bool:
    if node.op == "name":
        return truth[node.name]
    results = [evaluate(part, truth) for part in node.parts]
    return {"or": any, "and": all}[node.op](results) if node.op != "not" else not results[0]


def _either(words: list[str], names: Collection[str]) -> Node:
    return _chain("or", _both, words, names)


def _both(words: list[str], names: Collection[str]) -> Node:
    return _chain("and", _negated, words, names)


def _chain(op: str, below: Callable[..., Node], words: list[str], names: Collection[str]) -> Node:
    parts = [below(words, names)]
    while words[-1] == op:
        words.pop()
        parts.append(below(words, names))
    return parts[0] if len(parts) == 1 else Node(op, parts=tuple(parts))


def _negated(words: list[str], names: Collection[str]) -> Node:
    word = words.pop()
    if word == "not":
        return Node("not", parts=(_negated(words, names),))
    if word == "(":
        node = _either(words, names)
        if words.pop() != ")":
            raise LoadError("a parenthesis is not closed")
        return node
    if word in ("1", "all") and words[-1] == "of":
        wanted = [words.pop(), words.pop()][1]
        pattern = re.escape(wanted).replace(r"\*", ".*") if wanted != "them" else "(?!_).*"
        found = tuple(Node("name", n) for n in sorted(names) if re.fullmatch(pattern, n))
        if not found:
            raise LoadError(f"no selection is named by {word} of {wanted!r}")
        return Node("or" if word == "1" else "and", parts=found)
    if word not in names:
        raise LoadError(f"not a selection: {word!r}")
    return Node("name", word)
