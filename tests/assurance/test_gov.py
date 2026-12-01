"""T6.06, T6.10 to T6.13: the files of gov/ (GOVERNANCE, CONTROLS sections 2 to 6)."""

from __future__ import annotations

import re
import shutil
from dataclasses import replace
from datetime import date, timedelta
from pathlib import Path

import pytest
import yaml

from assurance import gov, identifiers, inventory
from assurance.gov import Invalid
from assurance.status import Control

ROOT = Path(__file__).resolve().parents[2]
CATALOGS = ROOT / "gov" / "catalogs"
SMALL = {
    "csf": {"PR.AA-05": True, "PR.AC-01": False},
    "sp800_53": {"AC-3": True, "AC-3(1)": False},
    "asvs": {"V8.2.1": True},
}


@pytest.fixture
def tree(tmp_path: Path) -> Path:
    """A copy of gov/ that a test may break."""
    shutil.copytree(ROOT / "gov", tmp_path / "gov", ignore=shutil.ignore_patterns("catalogs"))
    return tmp_path


def edit(root: Path, name: str, old: str, new: str) -> None:
    path = root / "gov" / name
    text = path.read_text(encoding="utf-8")
    assert old in text
    path.write_text(text.replace(old, new, 1), encoding="utf-8")


def a_control(**maps: tuple[str, ...]) -> gov.ControlFile:
    every = {key: maps.get(key, ()) for key in gov.MAPS}
    return gov.ControlFile(
        Control("C01", "behaviour", 1), "ci", "", "routes", ("x",), ("T1.01",), "", every, ()
    )


def test_nine_controls_as_in_controls_section_2():
    text = (ROOT / "docs" / "CONTROLS.md").read_text(encoding="utf-8")
    section = text.partition("## 2. The nine controls")[2].partition("## 3.")[0]
    rows = re.findall(r"^\| (C\d\d) \| ([^|]+) \| (\w+) \| (\w+) \| (\d+)", section, re.MULTILINE)
    controls = gov.controls()
    assert [r[0] for r in rows] == list(controls) == [f"C{n:02d}" for n in range(1, 10)]
    raw = {c["id"]: c for c in gov.read(ROOT, "controls.yaml")["controls"]}
    for name, objective, need, env, population in rows:
        control = controls[name]
        assert (control.rule.need, control.env) == (need, env)
        assert control.objective.rstrip(".") == objective.strip().rstrip(".")
        assert raw[name]["population"] == int(population)


def test_identifiers_as_in_controls_section_2():
    text = (ROOT / "docs" / "CONTROLS.md").read_text(encoding="utf-8")
    section = text.partition("## 2. The nine controls")[2].partition("## 3.")[0]
    rows = re.findall(
        r"^\| (C\d\d) \| ([^|]*) \| ([^|]*) \| ([^|]*) \| ([^|]*) \| ([\d, ]+) \| ([^|]*) \|$",
        section,
        re.MULTILINE,
    )
    assert len(rows) == 9
    for name, csf, sp, asvs, _, cwe, risks in rows:
        control = gov.controls()[name]
        wanted_asvs = () if asvs == "none mapped" else tuple(asvs.split(", "))
        assert control.maps["csf"] == tuple(csf.split(", "))
        assert control.maps["sp800_53"] == tuple(sp.split(", "))
        assert control.maps["asvs"] == wanted_asvs
        assert control.maps["cwe"] == tuple(map(int, cwe.split(", ")))
        assert control.risks == tuple(risks.split(", "))


def test_t6_06_identifiers_exist_and_are_in_force():
    if not all((CATALOGS / name).exists() for name in identifiers.CATALOGS.values()):
        pytest.skip("catalogs are fetched by make verify-sources; the assurance job needs them")
    found = identifiers.load(CATALOGS)
    assert identifiers.problems(gov.controls().values(), found) == []
    assert len(found["sp800_53"]) == 1196
    assert sum(not alive for alive in found["sp800_53"].values()) == 182
    assert len(found["asvs"]) == 345
    wrong = a_control(csf=("PR.AA-99",), sp800_53=("AC-3(99)",))
    assert len(identifiers.problems([wrong], found)) == 2


@pytest.mark.parametrize(
    "maps",
    [
        {"csf": ("PR.AA-99",)},
        {"sp800_53": ("AC-3(99)",)},
        {"csf": ("PR.AC-01",)},
        {"sp800_53": ("AC-3(1)",)},
        {"asvs": ("8.2.1",)},
    ],
)
def test_t6_06_unknown_or_withdrawn_fails(maps):
    assert len(identifiers.problems([a_control(**maps)], SMALL)) == 1


def test_t6_06_known_ones_pass():
    good = a_control(csf=("PR.AA-05",), sp800_53=("AC-3",), asvs=("V8.2.1",))
    assert identifiers.problems([good], SMALL) == []


def test_t6_06_no_catalog_is_an_error(tmp_path: Path):
    with pytest.raises(Invalid, match="verify-sources"):
        identifiers.load(tmp_path)


@pytest.mark.parametrize(
    "old,new",
    [
        ("relation: supports", "relation: satisfies"),
        ("need: behaviour", "need: talk"),
        ("max_age: 259200", "max_age: 0"),
        ("min_tested: 0", "min_tested: true"),
        ("env: ci", "env: local"),
        ("id: C02", "id: C01"),
        ("inventory: routes", "inventory: routes\n    status: PASSING"),
    ],
)
def test_a_broken_control_file_is_refused(tree: Path, old: str, new: str):
    edit(tree, "controls.yaml", old, new)
    with pytest.raises(Invalid):
        gov.controls(tree)


def test_t6_10_an_expired_exception_is_named():
    items = gov.exceptions()
    assert [e.id for e in items] == [f"EX0{n}" for n in range(1, 6)]
    first = items[0]
    assert gov.expired(items, first.expires) == []
    late = first.expires + timedelta(days=1)
    assert "EX01" in gov.expired(items, late)
    assert gov.expired([replace(first, closed=first.expires)], late) == []


def test_t6_10_nothing_is_expired_today():
    today = date.today()  # noqa: DTZ011 - a day of the calendar, not a moment
    assert gov.expired(gov.exceptions(), today) == []


def test_no_exception_is_longer_than_90_days(tree: Path):
    edit(tree, "exceptions.yaml", "expires: 2027-03-01", "expires: 2027-03-02")
    with pytest.raises(Invalid, match="90 days"):
        gov.exceptions(tree)


def test_acceptances_and_approvals_are_the_owners():
    """Nobody but the owner fills these in; here they are open."""
    assert all(r.acceptance is None for r in gov.risks())
    assert all(e.approved is None for e in gov.exceptions())


def test_t6_11_statements():
    statements = gov.statements()
    policies = {p: [s for s in statements if s.id.startswith(f"{p}.")] for p in ("P1", "P2")}
    for name, found in policies.items():
        assert 6 <= len(found) <= 8, name
        assert [s.id for s in found] == [f"{name}.{n}" for n in range(1, len(found) + 1)]
        assert any(s.unenforced for s in found), name
        assert all(bool(s.controls) != bool(s.unenforced) for s in found)
    assert {c for s in statements for c in s.controls} <= set(gov.controls())
    texts = gov.policy_text()
    assert list(texts) == [s.id for s in statements]
    assert not any(gov.VAGUE.search(text) for text in texts.values())


@pytest.mark.parametrize(
    "old,new",
    [
        ("| C03 |", "| nobody |"),
        ("must be refused on its next request", "must be refused regularly"),
        ("must be refused on its next request", "is refused on its next request"),
        ("| UNENFORCED: nothing", "| UNENFORCED nothing"),
        ("| C03 |", "| C03 | x |"),
    ],
)
def test_t6_11_a_statement_that_cannot_be_tested_is_refused(tree: Path, old: str, new: str):
    edit(tree, "policies/P1.md", old, new)
    with pytest.raises(Invalid):
        gov.statements(tree)


def test_t6_11_a_statement_with_nothing_behind_it_is_listed(tree: Path):
    edit(tree, "policies/P1.md", "| C03 |", "| |")
    empty = [s for s in gov.statements(tree) if not s.controls and not s.unenforced]
    assert [s.id for s in empty] == ["P1.2"]


@pytest.mark.parametrize("field", ["residual", "inherent", "level", "blast_before"])
def test_t6_12_a_typed_level_is_refused(tree: Path, field: str):
    edit(tree, "risks.yaml", "treatment: reduce", f"treatment: reduce\n    {field}: LOW")
    with pytest.raises(Invalid, match=field):
        gov.risks(tree)


def test_six_risks_as_in_governance_section_3():
    text = (ROOT / "docs" / "GOVERNANCE.md").read_text(encoding="utf-8")
    section = text.partition("## 3. The six risks")[2].partition("## 4.")[0]
    rows = re.findall(r"^\| (RK\d\d) \| [^|]+ \| (\d)[^|]* \| ([C\d, ]+) \|", section, re.MULTILINE)
    risks = gov.risks()
    assert [(r.id, str(r.position), ", ".join(r.controls)) for r in risks] == rows
    assert len(risks) == 6
    for risk in risks:
        for control in risk.controls:
            assert risk.id in gov.controls()[control].risks
    with pytest.raises(StopIteration):
        next(r for r in risks if r.id == "RK06" and r.blast_from)


@pytest.mark.parametrize(
    "old,new",
    [("position: 1", "position: 3"), ("treatment: reduce", "treatment: hope"),
     ("If a person with an account", "A person with an account")],
)  # fmt: skip
def test_a_broken_risk_is_refused(tree: Path, old: str, new: str):
    edit(tree, "risks.yaml", old, new)
    with pytest.raises(Invalid):
        gov.risks(tree)


def test_t6_13_27_rows_and_the_pair():
    raw = gov.read(ROOT, "failure_modes.yaml")
    rows = raw["rows"]
    assert len(rows) == 27
    assert sum(r["set"] == "own" for r in rows) == 18
    assert sum(r["set"] == "heldout" for r in rows) == 9
    assert [p["id"] for p in raw["pair"]] == ["PAIR1"]
    assert len(raw["reserve"]) == 9
    for control in gov.controls():
        assert sum(r["control"] == control for r in rows) == 3
    table = (ROOT / "docs" / "CONTROLS.md").read_text(encoding="utf-8").partition("## 8.")[2]
    listed = re.findall(r"^\| (C\d\d\.\w+|PAIR1) \| (F\d|) ?\| ([\w ]+) \|", table, re.MULTILINE)
    assert [x[0] for x in listed] == [r["id"] for r in rows] + ["PAIR1"]
    for (name, group, kind), row in zip(listed, rows, strict=False):
        assert (name, group, kind.replace(" ", "")) == (row["id"], row["class"], row["set"])


def test_rows_agree_with_the_weaknesses():
    meta = yaml.safe_load((ROOT / "weak" / "meta.yaml").read_text(encoding="utf-8"))
    for row in gov.read(ROOT, "failure_modes.yaml")["rows"]:
        if row["set"] != "own":
            assert row["red"] is None
            continue
        there = meta["rows"][row["id"]]
        drift = [] if there["drift"] == "none" else [there["drift"]]
        assert sorted(row["off_way"]) == sorted(there["build"] + drift)
        assert row["class"] == there["class"]
        assert (row["attack"] or "none") == there["scenario"]
        assert sorted(row["red"]) == sorted(there["expect"]["evidence"])


def test_threats_mirror_the_document():
    text = (ROOT / "docs" / "THREAT-MODEL.md").read_text(encoding="utf-8")
    lines = [x for x in text.splitlines() if x.startswith("| TM")]
    rows = gov.read(ROOT, "threats.yaml")["threats"]
    assert len(rows) == len(lines) == 32
    for line, row in zip(lines, rows, strict=True):
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        assert row["id"] == cells[0]
        assert row["element"] == cells[1]
        assert ", ".join(row["stride"]) == cells[2]
        assert (row["threat"], row["answer"]) == (cells[3], cells[4])
        assert row["controls"] == re.findall(r"C\d\d", cells[5])
        assert set(re.findall(r"T\d\.\d\d", cells[6])) <= set(row["tests"])
        assert row["rules"] == re.findall(r"R\d\d", cells[7])


def test_cases_agree_with_the_specification():
    spec = (ROOT / "docs" / "SPEC.md").read_text(encoding="utf-8")
    cases = gov.read(ROOT, "cases.yaml")
    table = spec.partition("### 7.3 Allow table")[2].partition("### 7.4")[0]
    rows = re.findall(r"^\| `([a-z_.]+)` \| (\w+) \| (\w+) \| ([\w, ]+) \|", table, re.MULTILINE)
    wanted = [(a, k, None if s == "any" else s, r.split(", ")) for a, k, s, r in rows]
    assert [(r["action"], r["kind"], r["state"], r["roles"]) for r in cases["routes"]] == wanted
    routes = spec.partition("### 5.5 Routes")[2].partition("### 5.6")[0]
    listed = re.findall(r"^\| \d+ \| `(\w+ [^`?]+)[^`]*` \| `([a-z_.]+)` \|", routes, re.MULTILINE)
    assert [(r["route"], r["action"]) for r in cases["routes"]] == listed
    assert len(cases["tokens"]) == 17
    assert len(cases["tamper"]) == 4
    assert len(cases["containment"]) == 3


def test_populations_without_a_database():
    raw = {c["id"]: c["population"] for c in gov.read(ROOT, "controls.yaml")["controls"]}
    for name, control in gov.controls().items():
        if control.inventory != "tenant_tables":
            assert inventory.population(ROOT, control) == raw[name], name


@pytest.mark.db
def test_population_of_the_catalog(cluster):
    assert inventory.population(ROOT, gov.controls()["C02"]) == 8


def test_a_new_route_is_in_the_inventory(monkeypatch: pytest.MonkeyPatch):
    from payables import app

    real = app.create_app

    def more(deps):
        made = real(deps)
        made.add_api_route("/v1/export", lambda: "x", methods=["GET"])
        return made

    monkeypatch.setattr(app, "create_app", more)
    assert "GET /v1/export" in inventory.routes(ROOT)


def test_named_tests_are_known_to_testing():
    text = (ROOT / "docs" / "TESTING.md").read_text(encoding="utf-8")
    listed = set(re.findall(r"\| (T\d\.\d\d)", text))
    for a, b, c in re.findall(r"\| T(\d)\.(\d\d) to T\d\.(\d\d)", text):
        listed |= {f"T{a}.{n:02d}" for n in range(int(b), int(c) + 1)}
    for control in gov.controls().values():
        assert set(control.tests) <= listed, control.id
