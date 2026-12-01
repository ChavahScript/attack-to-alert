"""Scenario files, knobs, markers and routes (SCENARIOS 1, SPEC 5.5). T3.22."""

from __future__ import annotations

import re
from contextlib import suppress
from pathlib import Path

import pytest
import yaml
from hypothesis import given
from hypothesis import strategies as st

from tests.support import ROOT, needs

needs("scenarios/model.py")

from scenarios.model import (  # noqa: E402
    ROUTES,
    SCENARIOS,
    InvalidScenario,
    draw,
    load,
    new_marker,
    parse,
    route_of,
    split_attack,
)
from scenarios.steps import ATTACKS, TWINS  # noqa: E402

FILES = sorted((ROOT / "scenarios").rglob("*.yaml"))


@pytest.mark.parametrize("name", SCENARIOS)
def test_each_scenario_loads(name: str) -> None:
    scenario = load(name)
    assert scenario.id == name == scenario.action
    for variant in scenario.variants:
        attack = f"{name}{variant}"
        assert attack in ATTACKS
        assert attack in TWINS
        assert (ROOT / f"scenarios/steps/{name.lower()}.py").exists()


def test_the_ten_variants_are_those_of_the_table() -> None:
    assert sorted(ATTACKS) == sorted(TWINS) == [
        "S01a", "S01b", "S02a", "S02b", "S03", "S04a", "S04b", "S05", "S06a", "S06b",
    ]  # fmt: skip


# SCENARIOS section 2: build where it works, and the layer that blocks it on main.
EXPECTED = {
    "S01a": (["W01", "DR1"], "authz"),
    "S01b": (["W03"], "rls"),
    "S02a": (["W04"], "authz"),
    "S02b": (["W05"], "model"),
    "S03": (["W02"], "authz"),
    "S04a": (["W06"], "token"),
    "S04b": (["W07"], "authz"),
    "S05": (["W09"], "no_secret"),
    "S06a": (["W10"], "grant"),
    "S06b": (["W10"], "grant"),
}


@pytest.mark.parametrize("attack", EXPECTED)
def test_build_and_layer(attack: str) -> None:
    scenario, name = split_attack(attack)
    variant = load(scenario).variant(name)
    assert (list(variant.build), variant.blocked_by) == EXPECTED[attack]


@pytest.mark.parametrize("path", FILES, ids=lambda p: p.name)
def test_no_file_holds_a_host_an_address_or_a_token(path: Path) -> None:
    text = path.read_text(encoding="utf-8")
    assert not re.search(r"https?://|\d{1,3}(\.\d{1,3}){3}|localhost|eyJ|:\d{4}/", text)


@pytest.mark.parametrize("path", sorted((ROOT / "scenarios").rglob("*.py")), ids=lambda p: p.name)
def test_no_step_holds_a_host_or_an_address(path: Path) -> None:
    text = path.read_text(encoding="utf-8")
    assert not re.search(r"https?://|\d{1,3}(\.\d{1,3}){3}|localhost|urllib|httpx|socket", text)


def test_the_routes_are_the_14_of_the_specification_and_download() -> None:
    spec = (ROOT / "docs" / "SPEC.md").read_text(encoding="utf-8")
    table = spec.split("### 5.5 Routes")[1].split("### 5.6")[0]
    listed = {m.removesuffix("?q=") for m in re.findall(r"\| \d+ \| `([A-Z]+ /v1/[^`]*)`", table)}
    assert len(listed) == 14
    assert set(ROUTES) == listed | {"GET /v1/download"}


@pytest.mark.parametrize(
    "method, path",
    [
        ("GET", "/healthz"),
        ("GET", "/lab/challenge"),
        ("DELETE", "/v1/invoices/x"),
        ("GET", "http://api:8000/v1/invoices"),
        ("GET", "//example.com/v1/invoices"),
        ("GET", "/v1/invoices/../audit"),
        ("GET", "/v1/invoices/.."),
        ("GET", "/v1/invoices?q=x"),
        ("GET", "/v1/invoices/a#b"),
        ("GET", "/v1/invoices/a/b"),
        ("GET", "/v1/invoices/a\n"),
        ("GET", "/v1/invoices/"),
        ("GET", "/v1/invoices/a@example.com"),
        ("get", "/v1/invoices"),
    ],
)
def test_everything_else_is_refused(method: str, path: str) -> None:
    with pytest.raises(InvalidScenario):
        route_of(method, path)


@given(st.text(max_size=8), st.text(max_size=60))
def test_a_random_request_is_one_of_the_routes_or_refused(method: str, path: str) -> None:
    with suppress(InvalidScenario):
        assert route_of(method, path) in ROUTES


def test_a_route_is_named_by_its_template() -> None:
    assert route_of("GET", "/v1/invoices/6f1c0e1e-3c1b") == "GET /v1/invoices/{id}"
    assert route_of("POST", "/v1/vendors/v-1/bank-changes") == "POST /v1/vendors/{id}/bank-changes"


def test_knobs_of_a_table_row_are_the_defaults() -> None:
    for name in SCENARIOS:
        scenario = load(name)
        assert draw(scenario, 11, True) == {k: v.default for k, v in scenario.knobs.items()}


def test_drawn_knobs_fit_and_repeat() -> None:
    for name in SCENARIOS:
        scenario = load(name)
        seen = [draw(scenario, seed, False) for seed in range(21, 31)]
        assert seen == [draw(scenario, seed, False) for seed in range(21, 31)]
        for knob, value in ((k, v) for s in seen for k, v in s.items()):
            limits = scenario.knobs[knob]
            if limits.values:
                assert value in limits.values
            else:
                assert limits.low <= value <= limits.high  # type: ignore[operator]


@pytest.mark.parametrize(
    "change",
    [
        {"id": "S07"},
        {"action": "S02"},
        {"host": "api"},
        {"knobs": {"x": {"default": 1}}},
        {"knobs": {"x": {"default": 9, "low": 1, "high": 3}}},
        {"knobs": {"x": {"default": True, "low": 0, "high": 3}}},
        {"knobs": {"x": {"default": 1, "low": 1, "high": 3, "more": 1}}},
        {"variants": {"a": {"build": ["W01"]}}},
    ],
)
def test_a_file_with_another_form_is_refused(change: dict[str, object]) -> None:
    data = yaml.safe_load((ROOT / "scenarios" / "S01.yaml").read_text(encoding="utf-8"))
    parse(data)
    with pytest.raises(InvalidScenario):
        parse(data | change)


@pytest.mark.parametrize("attack", ["S07", "s01a", "S01c", "", "S01aa", "R01"])
def test_not_an_attack(attack: str) -> None:
    with pytest.raises(InvalidScenario):
        split_attack(attack)


def test_t3_22_one_hundred_runs_have_one_hundred_markers() -> None:
    from witness.main import MARKER

    markers = [new_marker() for _ in range(100)]
    assert len(set(markers)) == 100
    assert all(MARKER.fullmatch(m) for m in markers)
