"""T4.26: HX01 to HX12 of SPEC 11.3, and what SPEC 11.4 and 11.5 say about pairs and the budget."""

from __future__ import annotations

from math import inf
from typing import Any

import pytest

from tests.support import needs

needs("evalkit/score.py")

from evalkit.score import budget, first_hit, hit, pair, start  # noqa: E402

ROUTE = "GET /v1/invoices/{id}"
TRUTH = {
    "t_off": 880_000,
    "t_first": 1_000_000,
    "t_end": 1_060_000,
    "switched_off": {"control": "C01", "off_way": "W01", "names": [ROUTE]},
    "entities": {
        "actor": ["u-t2-clerk"],
        "session": ["aaaaaaaaaaaa"],
        "source_address": ["172.30.77.31"],
    },
    "event_uids": ["e1", "e2"],
}
STOPPED = TRUTH | {
    "switched_off": {
        "control": "C07",
        "off_way": "DR2",
        "names": ["api", "idp", "respond", "collector"],
    }
}


def alert(opens: int, **changes: Any) -> dict[str, Any]:
    base = {
        "alert_id": "R01-000001",
        "rule_id": "R01",
        "level": "medium",
        "change": "OPEN",
        "merged": None,
        "group": ["u-t2-clerk"],
        "entities": {"actor": "u-t2-clerk"},
        "evidence_uids": ["e2", "x9"],
        "detect_time": opens * 1000,
    }
    return base | changes


def route_alert(opens: int, route: str, rule: str = "R04") -> dict[str, Any]:
    return alert(
        opens,
        rule_id=rule,
        level="high",
        group=[route],
        entities={"route": route},
        evidence_uids=["benign"],
    )


CASES = {
    "HX01": (alert(1030), TRUTH, "hit"),
    "HX02": (alert(1030, level="low"), TRUTH, "nothing"),
    "HX03": (alert(1030, entities={"actor": "u-t1-auditor"}), TRUTH, "false"),
    "HX04": (alert(1030, evidence_uids=["x9"]), TRUTH, "false"),
    "HX05": (alert(1661), TRUTH, "late"),
    "HX06": (alert(999), TRUTH, "false"),
    "HX07": (route_alert(1030, ROUTE), TRUTH, "hit"),
    "HX08": (route_alert(1030, "GET /v1/vendors/{id}"), TRUTH, "false"),
    "HX09": (
        alert(1030, rule_id="R10", entities={"source": "api"}, group=["api"], evidence_uids=[]),
        STOPPED,
        "hit",
    ),
    "HX11": (route_alert(900, ROUTE), TRUTH, "hit"),
    "HX12": (route_alert(870, ROUTE), TRUTH, "false"),
}


@pytest.mark.parametrize("case", CASES)
def test_t4_26_hit(case: str) -> None:
    record, truth, expected = CASES[case]
    assert hit(record, truth) == expected


def test_t4_26_hx10_the_first_of_two_hits_gives_the_time() -> None:
    later, sooner = alert(1050, alert_id="R01-000001"), alert(1030, alert_id="R02-000001")
    wrong = alert(1010, entities={"actor": "u-t1-auditor"})
    update = alert(1005, change="UPDATE")
    assert first_hit([later, sooner, wrong, update], TRUTH) is sooner
    assert first_hit([wrong], TRUTH) is None


def test_t4_26_hx11_counts_seconds_from_the_control_going_off() -> None:
    assert 900_000 - start(route_alert(900, ROUTE), TRUTH) == 20_000
    assert 1_030_000 - start(alert(1030), TRUTH) == 30_000


@pytest.mark.parametrize(
    "opens, expected", [(1000, "hit"), (1660, "hit"), (999.999, "false"), (1660.001, "late")]
)
def test_the_window_is_closed_at_both_ends(opens: float, expected: str) -> None:
    assert hit(alert(0, detect_time=int(opens * 1000)), TRUTH) == expected


def test_a_late_alert_about_somebody_else_is_false() -> None:
    assert hit(alert(1661, entities={"actor": "u-t1-auditor"}), TRUTH) == "false"


def test_the_address_counts_only_if_the_alert_names_neither_actor_nor_session() -> None:
    here = "172.30.77.31"
    assert hit(alert(1030, entities={"source_address": here}), TRUTH) == "hit"
    assert hit(alert(1030, entities={"source_address": "172.30.77.30"}), TRUTH) == "false"
    other = {"actor": "u-t1-auditor", "source_address": here}
    assert hit(alert(1030, entities=other), TRUTH) == "false"
    by_session = {"actor": "u-t1-auditor", "session": "aaaaaaaaaaaa"}
    assert hit(alert(1030, entities=by_session), TRUTH) == "hit"
    assert (
        hit(alert(1030, entities={"actor": "", "session": None, "source_address": here}), TRUTH)
        == "hit"
    )
    assert hit(alert(1030, entities={}), TRUTH) == "false"


def test_an_unknown_level_is_an_error_and_not_a_silent_miss() -> None:
    with pytest.raises(ValueError):
        hit(alert(1030, level="urgent"), TRUTH)


@pytest.mark.parametrize(
    "rule, entities, group, expected",
    [
        ("R09", {"object": "api", "source": "collector"}, ["collector", ""], "hit"),
        ("R09", {"object": "idp"}, ["collector", ""], "false"),
        ("R11", {"object": "u-t1-clerk"}, ["u-t1-clerk"], "hit"),
        ("R11", {"actor": "u-t1-clerk", "object": "u-t1-dual"}, ["u-t1-dual"], "false"),
    ],
)
def test_the_other_control_rules(
    rule: str, entities: dict[str, str], group: list[str], expected: str
) -> None:
    truth = TRUTH | {"switched_off": {"names": ["api", "u-t1-clerk"]}}
    record = alert(1030, rule_id=rule, entities=entities, group=group, evidence_uids=["benign"])
    assert hit(record, truth) == expected


def run(seed: int = 11, **changes: Any) -> dict[str, Any]:
    base = {
        "row": "C02.F3",
        "control": "C02",
        "build": "main",
        "scenario": "S01a",
        "seed": seed,
        "outcome": "blocked",
        "blocked_by": "authz",
        "tenants": 0,
        "rows": 0,
        "alert_s": 4.0,
        "rule": "R01",
        "wrong_alerts": 0,
        "contain_s": 3.0,
    }
    return base | changes


def twin(seed: int = 11, **changes: Any) -> dict[str, Any]:
    base = {
        "scenario": "S01a",
        "seed": seed,
        "outcome": "blocked",
        "wrong_alerts": 0,
        "evidence": {"C02": {"status": "PASSING"}},
    }
    return base | changes


def test_t3_24_pair_makes_one_line_per_row_and_build() -> None:
    runs = [run(s, alert_s=a) for s, a in ((11, 4.0), (12, 9.0), (13, None))]
    other = run(row="C01.F1", control="C01", build="weak:C01.F1", blocked_by="rls")
    twins = [
        twin(11, evidence={"C02": {"status": "PASSING"}, "C01": {"status": "PASSING"}}),
        twin(12),
        twin(13),
    ]
    first, second = pair([*runs, other], twins)
    assert (first["row"], first["build"], first["n"]) == ("C01.F1", "weak:C01.F1", 1)
    assert first["attack"] == "blocked by rls"
    assert (second["row"], second["n"], second["attack"]) == ("C02.F3", 3, "blocked by authz")
    assert (second["alerts"], second["alert_s"], second["twin"]) == (2, 9.0, "clean")


def test_a_row_worked_if_it_worked_with_any_seed() -> None:
    runs = [run(11), run(12, outcome="worked", blocked_by="none", tenants=2, rows=20), run(13)]
    (line,) = pair(runs, [twin(11), twin(12), twin(13)])
    assert (line["attack"], line["worked"], line["tenants"], line["rows"]) == ("worked", 1, 2, 20)


def test_a_miss_in_two_of_three_is_an_infinite_median() -> None:
    runs = [run(11), run(12, alert_s=None, contain_s=None), run(13, alert_s=None, contain_s=None)]
    (line,) = pair(runs, [twin(11), twin(12), twin(13)])
    assert (line["alerts"], line["alert_s"], line["contain_s"]) == (1, inf, inf)


@pytest.mark.parametrize(
    "twins, reason",
    [
        ([], "the twin is missing"),
        ([twin(12)], "the twin is missing"),
        ([twin(scenario="S01b")], "the twin is missing"),
        ([twin(outcome="worked")], "the twin worked"),
        ([twin(outcome="failed")], "the twin failed"),
        ([twin(wrong_alerts=1)], "a wrong alert opened in the twin"),
        (
            [twin(evidence={"C02": {"status": "FAILING"}})],
            "the evidence of the twin is not PASSING",
        ),
        (
            [twin(evidence={"C01": {"status": "PASSING"}})],
            "the evidence of the twin is not PASSING",
        ),
    ],
)
def test_t3_24_void(twins: list[dict[str, Any]], reason: str) -> None:
    (line,) = pair([run()], twins)
    assert line["twin"] == "VOID"
    assert line["reasons"] == [f"seed 11: {reason}"]


def test_an_attack_that_did_not_run_makes_the_row_void() -> None:
    (line,) = pair([run(outcome="failed", blocked_by="none")], [twin()])
    assert line["twin"] == "VOID"


def test_a_row_without_a_check_is_not_void_for_its_evidence() -> None:
    (line,) = pair([run()], [twin(evidence=None)])
    assert line["twin"] == "clean"


@pytest.mark.parametrize("status, twin_is", [("PASSING", "clean"), ("FAILING", "VOID")])
def test_the_pair_needs_the_evidence_of_both_its_controls(status: str, twin_is: str) -> None:
    both = {"C01": {"status": "PASSING"}, "C02": {"status": status}}
    (line,) = pair([run(row="PAIR1", control="none")], [twin(evidence=both)])
    assert line["twin"] == twin_is


def test_a_row_without_an_attack() -> None:
    off = run(row="C09.F4", control="C09", scenario="none", outcome=None, blocked_by=None,
              alert_s=None, rule=None, contain_s=None)  # fmt: skip
    (line,) = pair(
        [off], [twin(scenario="none", outcome=None, evidence={"C09": {"status": "PASSING"}})]
    )
    assert (line["attack"], line["twin"]) == ("n/a", "clean")


def test_budget_counts_final_episodes() -> None:
    records = [
        alert(10, alert_id="R01-000001"),
        alert(20, alert_id="R01-000001", change="UPDATE"),
        alert(10, alert_id="R01-000002"),
        alert(30, alert_id="R01-000001", change="MERGE", merged="R01-000002"),
        alert(40, alert_id="R03-000001", level="high"),
        alert(40, alert_id="R08-000001", level="low"),
        alert(50, alert_id="R04-000001", level="high"),
        alert(60, alert_id="R04-000001", level="high", change="RETRACT", evidence_uids=[]),
        alert(70, alert_id="R02-000001", level="critical"),
        alert(80, alert_id="R04-000002", level="high"),
        alert(90, alert_id="R04-000002", level="high", change="RETRACT"),  # a part of it is left
        alert(99, alert_id="R10-000001", level="high", evidence_uids=[]),  # silence has no events
    ]
    assert budget(records, 1) == (5, 5.0, False)
    assert budget(records, 2.5) == (5, 2.0, True)
    assert budget(records, 1, hits=frozenset({"R02-000001"})) == (4, 4.0, False)
    assert budget([], 1) == (0, 0.0, True)
