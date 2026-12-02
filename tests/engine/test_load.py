"""T4.15, T4.16: every form that SPEC 10.1 to 10.4 does not accept is a load error naming the form.

Each case changes one thing in a rule that loads, writes it to a file of its own and loads that.
"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
import yaml

from tests.engine import reference
from tests.engine.cases import AFTER, BEFORE, COUNT, DISTINCT, ORDERED, SINGLE, rule_text
from tests.support import needs

needs("engine/load.py")

from engine import load  # noqa: E402

Docs = list[dict[str, Any]]
SILENCE = yaml.safe_dump(
    {
        **{k: v for k, v in yaml.safe_load(SINGLE).items() if k not in ("logsource", "detection")},
        "x-silence": {"sources": ["api", "idp"], "limit": 60},
    }
)
THREE = rule_text("temporal_ordered", 900, steps=3)


def change(*path: str | int, to: Any = None, drop: bool = False) -> Callable[[Docs], None]:
    def apply(docs: Docs) -> None:
        place: Any = docs
        for step in path[:-1]:
            place = place[step]
        if drop:
            del place[path[-1]]
        else:
            place[path[-1]] = to

    return apply


def two(*changes: Callable[[Docs], None]) -> Callable[[Docs], None]:
    def apply(docs: Docs) -> None:
        for c in changes:
            c(docs)

    return apply


def outer(*path: str | int, to: Any = None, drop: bool = False) -> Callable[[Docs], None]:
    return change(-1, *path, to=to, drop=drop)


def step(*path: str | int, to: Any = None, drop: bool = False) -> Callable[[Docs], None]:
    return change(0, *path, to=to, drop=drop)


# id, a rule that loads, the change, a word that the message must hold (any of them)
FORMS: list[tuple[str, str, Callable[[Docs], None], tuple[str, ...]]] = [
    ("key-fields", SINGLE, outer("fields", to=["actor_uid"]), ("fields",)),
    ("key-custom", SINGLE, outer("x-custom", to=1), ("x-custom",)),
    ("key-related", SINGLE, outer("related", to=[]), ("related",)),
    ("key-in-step", COUNT, step("level", to="low"), ("level",)),
    ("author-in-step", COUNT, step("author", to="somebody"), ("author",)),
    ("level-missing", SINGLE, outer("level", drop=True), ("level",)),
    ("level-unknown", SINGLE, outer("level", to="severe"), ("severe", "level")),
    ("level-upper-case", SINGLE, outer("level", to="High"), ("High", "level")),
    ("author-missing", SINGLE, outer("author", drop=True), ("author",)),
    ("license-missing", SINGLE, outer("license", drop=True), ("license",)),
    ("logsource-missing", SINGLE, outer("logsource", drop=True), ("logsource",)),
    ("logsource-product", SINGLE, outer("logsource", to={"product": "windows"}), ("windows",)),
    (
        "logsource-category",
        SINGLE,
        outer("logsource", to={"product": "payables", "category": "x"}),
        ("category",),
    ),
    (
        "logsource-service",
        SINGLE,
        outer("logsource", to={"product": "payables", "service": "sshd"}),
        ("sshd", "service"),
    ),
    ("detection-missing", COUNT, step("detection", drop=True), ("detection",)),
    ("condition-missing", SINGLE, outer("detection", "condition", drop=True), ("condition",)),
    ("condition-list", SINGLE, outer("detection", "condition", to=["use", "use"]), ("condition",)),
    ("condition-pipe", SINGLE, outer("detection", "condition", to="use | count() > 5"), ("|",)),
    ("condition-near", SINGLE, outer("detection", "condition", to="use near use"), ("near",)),
    ("condition-2-of", SINGLE, outer("detection", "condition", to="2 of use"), ("2",)),
    ("condition-unknown", SINGLE, outer("detection", "condition", to="nothing"), ("nothing",)),
    ("condition-upper-case", SINGLE, outer("detection", "condition", to="use AND use"), ("AND",)),
    ("timeframe", SINGLE, outer("detection", "timeframe", to="5m"), ("timeframe", "5m", "map")),
    (
        "keyword-search",
        SINGLE,
        outer("detection", "use", to=["a", "b"]),
        ("keyword", "list of maps"),
    ),
    ("modifier-re", SINGLE, outer("detection", "use", to={"client|re": "a"}), ("re",)),
    ("modifier-cidr", SINGLE, outer("detection", "use", to={"src_ip|cidr": "a"}), ("cidr",)),
    (
        "modifier-base64",
        SINGLE,
        outer("detection", "use", to={"client|base64offset|contains": "a"}),
        ("base64offset",),
    ),
    (
        "modifier-windash",
        SINGLE,
        outer("detection", "use", to={"client|windash": "a"}),
        ("windash",),
    ),
    ("modifier-expand", SINGLE, outer("detection", "use", to={"client|expand": "a"}), ("expand",)),
    ("modifier-wide", SINGLE, outer("detection", "use", to={"client|wide": "a"}), ("wide",)),
    ("modifier-neq", SINGLE, outer("detection", "use", to={"client|neq": "a"}), ("neq",)),
    (
        "modifier-all-single",
        SINGLE,
        outer("detection", "use", to={"client|contains|all": "a"}),
        ("all",),
    ),
    ("gt-text", SINGLE, outer("detection", "use", to={"count|gt": "1"}), ("gt", "integer")),
    ("gt-boolean", SINGLE, outer("detection", "use", to={"count|gte": True}), ("gte", "integer")),
    ("exists-text", SINGLE, outer("detection", "use", to={"count|exists": "yes"}), ("exists",)),
    ("type-temporal", COUNT, outer("correlation", "type", to="temporal"), ("temporal",)),
    ("type-value-sum", COUNT, outer("correlation", "type", to="value_sum"), ("value_sum",)),
    ("type-missing", COUNT, outer("correlation", "type", drop=True), ("type",)),
    ("rules-unknown", COUNT, outer("correlation", "rules", to=["nobody"]), ("nobody",)),
    ("rules-empty", COUNT, outer("correlation", "rules", to=[]), ("rules", "rule", "[]")),
    ("step-nobody-names", THREE, outer("correlation", "rules", to=["step_1", "step_2"]), ("step",)),
    *[
        (
            f"condition-{word}",
            COUNT,
            outer("correlation", "condition", to={word: 5}),
            (word, "gte"),
        )
        for word in ("lt", "lte", "eq", "neq")
    ],
    (
        "condition-two",
        COUNT,
        outer("correlation", "condition", to={"gte": 5, "gt": 4}),
        ("condition",),
    ),
    (
        "condition-text",
        COUNT,
        outer("correlation", "condition", to={"gte": "5"}),
        ("integer", "gte"),
    ),
    (
        "condition-boolean",
        COUNT,
        outer("correlation", "condition", to={"gte": True}),
        ("integer", "gte"),
    ),
    ("condition-none", COUNT, outer("correlation", "condition", drop=True), ("condition",)),
    (
        "field-missing",
        DISTINCT,
        outer("correlation", "condition", to={"gte": 2}),
        ("field",),
    ),
    (
        "field-on-count",
        COUNT,
        outer("correlation", "condition", to={"gte": 2, "field": "client"}),
        ("field",),
    ),
    (
        "condition-on-ordered",
        ORDERED,
        outer("correlation", "condition", to={"gte": 2}),
        ("condition",),
    ),
    (
        "one-step",
        ORDERED,
        two(change(1, to={}), lambda d: d.pop(1), outer("correlation", "rules", to=["step_1"])),
        ("step",),
    ),
    *[
        (f"timespan-{span}", COUNT, outer("correlation", "timespan", to=span), ("timespan", "span"))
        for span in ("25h", "2d", "90000s", "1w", "5M", "5", "", "0s", "1.5h", "-5s", 60)
    ],
    ("timespan-missing", COUNT, outer("correlation", "timespan", drop=True), ("timespan",)),
    ("group-by-missing", COUNT, outer("correlation", "group-by", drop=True), ("group-by",)),
    ("group-by-empty", COUNT, outer("correlation", "group-by", to=[]), ("group",)),
    (
        "group-by-four",
        COUNT,
        outer("correlation", "group-by", to=["actor_uid", "src_ip", "session_uid", "resource_uid"]),
        ("group",),
    ),
    *[
        (f"group-by-{f}", COUNT, outer("correlation", "group-by", to=[f]), (f,))
        for f in ("unmapped.memo", "unmapped.q", "unmapped.user_agent", "memo")
    ],
    (
        "alias-unknown-step",
        ORDERED,
        two(
            outer("correlation", "group-by", to=["person"]),
            outer(
                "correlation",
                "aliases",
                to={"person": {"step_1": "actor_uid", "nobody": "actor_uid"}},
            ),
        ),
        ("person", "alias", "nobody"),
    ),
    # SPEC 10.1: an alias names one field per step. Anything else is a load error, not a crash.
    *[
        (
            f"alias-field-{kind}",
            ORDERED,
            two(
                outer("correlation", "group-by", to=["person"]),
                outer(
                    "correlation",
                    "aliases",
                    to={"person": {"step_1": value, "step_2": "actor_uid"}},
                ),
            ),
            ("person", "alias", "group"),
        )
        for kind, value in (("list", ["actor_uid"]), ("map", {"a": "actor_uid"}), ("empty", ""))
    ],
    ("generate", COUNT, outer("correlation", "generate", to=True), ("generate",)),
    ("absence-mode", BEFORE, outer("x-absence", "mode", to="around"), ("around", "mode")),
    ("absence-mode-missing", BEFORE, outer("x-absence", "mode", drop=True), ("mode",)),
    ("absence-event", BEFORE, outer("x-absence", "event", to="nobody"), ("nobody",)),
    ("absence-key", AFTER, outer("x-absence", "threshold", to=2), ("threshold",)),
    ("absence-span", AFTER, outer("x-absence", "timespan", to="25h"), ("timespan", "span")),
    ("absence-group", AFTER, outer("x-absence", "group-by", drop=True), ("group-by",)),
    ("silence-source", SILENCE, outer("x-silence", "sources", to=["sshd"]), ("sshd", "sources")),
    ("silence-none", SILENCE, outer("x-silence", "sources", to=[]), ("sources",)),
    ("silence-limit", SILENCE, outer("x-silence", "limit", to="60s"), ("limit",)),
    ("silence-key", SILENCE, outer("x-silence", "group-by", to=["log_name"]), ("group-by",)),
    ("two-kinds", COUNT, outer("x-silence", to={"sources": ["api"], "limit": 60}), ("one",)),
    ("no-kind", COUNT, outer("correlation", drop=True), ("one",)),
    ("not-a-map", SINGLE, lambda d: d.append("text"), ("map",)),  # type: ignore[arg-type]
]


@pytest.mark.parametrize("text", [SINGLE, COUNT, DISTINCT, ORDERED, THREE, BEFORE, AFTER, SILENCE])
def test_the_rules_that_are_changed_do_load(text: str) -> None:
    rule = load.load_text(text, "R99")
    assert rule.id == "R99"
    reference.load_text(text, "R99")


@pytest.mark.parametrize("ident, text, changed, words", FORMS, ids=[f[0] for f in FORMS])
def test_t4_15(
    ident: str,
    text: str,
    changed: Callable[[Docs], None],
    words: tuple[str, ...],
    tmp_path: Path,
) -> None:
    docs = list(yaml.safe_load_all(text))
    changed(docs)
    path = tmp_path / "R99.yml"
    path.write_text(yaml.safe_dump_all(docs, sort_keys=False), encoding="utf-8")
    with pytest.raises(load.LoadError) as error:
        load.load_file(path)
    assert any(w in str(error.value) for w in words), str(error.value)


@pytest.mark.parametrize(
    "broken",
    ["title: [", "a: 1\na: 2", "- a", "", "title: x\n---\n", "title: !!python/name:os.sep"],
)
def test_not_a_rule_file(broken: str) -> None:
    with pytest.raises(load.LoadError):
        load.load_text(broken, "R99")


def ordered(*names: Any) -> str:
    docs = list(yaml.safe_load_all(rule_text("temporal_ordered", 900, steps=len(names))))
    for doc, name in zip(docs, names, strict=False):
        doc["detection"]["use"] = {"activity_name": name} if name else {"decision": "allow"}
    return yaml.safe_dump_all(docs, sort_keys=False)


@pytest.mark.parametrize(
    "names",
    [
        ("invoice.read", "invoice.read"),
        ("invoice.read", "Invoice.READ"),
        (["invoice.read", "invoice.edit"], ["invoice.submit", "invoice.edit"]),
        ("invoice.read", "invoice.edit", "invoice.read"),
        ("invoice.*", "vendor.read"),
        ("invoice.rea?", "vendor.read"),
        (["invoice.read", "invoice.e*"], "vendor.read"),
        (None, "vendor.read"),
        ("vendor.read", None),
    ],
)
def test_t4_16_one_event_cannot_serve_two_steps(names: tuple[Any, ...]) -> None:
    with pytest.raises(load.LoadError, match="activity_name"):
        load.load_text(ordered(*names), "R99")
    with pytest.raises(reference.NotAccepted):
        reference.load_text(ordered(*names), "R99")


def test_t4_16_steps_with_names_of_their_own_load() -> None:
    load.load_text(ordered(["invoice.read", "invoice.edit"], "vendor.read"), "R99")


def test_the_loader_says_how_many_it_refused_and_why(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "R01.yml").write_text(COUNT, encoding="utf-8")
    (tmp_path / "R02.yml").write_text(COUNT.replace("event_count", "value_sum"), encoding="utf-8")
    rules, refused = load.load_rules(tmp_path)
    assert [r.id for r in rules] == ["R01"]
    assert len(refused) == 1
    assert "R02.yml" in refused[0]
    assert "value_sum" in refused[0]
    assert load.main(["load", str(tmp_path)]) == 1
    assert "value_sum" in capsys.readouterr().out


def test_the_twelve_rules_load() -> None:
    rules, refused = load.load_rules(Path(__file__).resolve().parents[2] / "rules")
    assert refused == []
    assert len(rules) == 12
