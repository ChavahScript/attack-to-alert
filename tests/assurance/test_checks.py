"""T6.08 and T6.14 to T6.19: the checks and their planted bad cases (CONTROLS section 7)."""

from __future__ import annotations

import json
import subprocess
import sys
from dataclasses import replace
from datetime import date, timedelta
from pathlib import Path

import pytest

from assurance import gov, inventory, triage
from assurance.checks import c01, c02, c03, c04, c05, c06, c07, c08, c09
from assurance.collect import checks
from assurance.findings import dump
from assurance.run import (
    Check,
    Context,
    NotRun,
    Outcome,
    judge_tests,
    named_tests,
    run,
    verdict,
    worst,
)
from tests.support import needs

needs("rules/R01.yml", "engine/run.py", "weak/EB2.patch")

ROOT = Path(__file__).resolve().parents[2]
EVERY = [c for name in gov.controls() for c in checks(name)]
NEEDS_DATABASE = {"C01 behaviour ci"}  # whose bad case is a route added to the application


def test_every_control_has_a_check_that_can_count():
    for name, control in gov.controls().items():
        made = [c for c in checks(name) if c.env == control.env]
        kinds = {c.kind for c in made}
        assert control.rule.need in kinds, name
        assert all(c.control == name for c in checks(name))


@pytest.mark.parametrize("check", EVERY, ids=[c.name for c in EVERY])
def test_t6_08_each_bad_case_is_caught(check: Check, request: pytest.FixtureRequest):
    if check.name in NEEDS_DATABASE:
        pytest.skip("the same test with a database is test_t6_08_bad_cases_with_a_database")
    cases = check.planted(Context(ROOT))
    assert any(want != "pass" for _, _, want in cases)
    for name, subject, want in cases:
        assert check.judge(subject).result == want, name


@pytest.mark.parametrize("check", EVERY, ids=[c.name for c in EVERY])
def test_t6_08_a_check_that_catches_nothing_is_an_error(check: Check):
    """Whatever the real answer would have been: here it would have been a pass."""
    if check.name in NEEDS_DATABASE:
        pytest.skip("needs a database")
    blind = replace(check, judge=lambda _: Outcome("pass", 1, 1), observe=lambda _: None)
    got = run(blind, Context(ROOT))
    assert got.result == "error"
    assert "planted bad case not caught" in got.notes[0]


def test_t6_08_rules_of_running_a_check():
    good = Check(
        "C01", "static", "ci", lambda _: 1, lambda x: verdict(1, 1, [] if x else ["bad"]),
        lambda _: [("zero", 0, "fail")],
    )  # fmt: skip
    ctx = Context(ROOT)
    assert run(good, ctx) == Outcome("pass", 1, 1)
    assert run(replace(good, observe=lambda _: 0), ctx).result == "fail"
    assert run(replace(good, planted=lambda _: []), ctx).result == "error"

    def breaks(_: object) -> None:
        raise RuntimeError("broken")

    def absent(_: object) -> None:
        raise NotRun("no lab")

    assert run(replace(good, observe=breaks), ctx).result == "error"
    assert run(replace(good, observe=absent), ctx).result == "not_run"
    assert run(replace(good, judge=breaks), ctx).result == "error"


def test_nothing_looked_at_is_no_pass():
    assert verdict(0, 0, []).result == "error"
    assert verdict(5, 0, []).result == "error"
    assert worst([]).result == "not_run"
    assert worst([Outcome("pass", 1, 1), Outcome("not_run")]).result == "not_run"
    assert worst([Outcome("pass", 1, 1), Outcome("error"), Outcome("fail")]).result == "fail"


@pytest.mark.parametrize("check", [c for c in EVERY if c.env == "lab"], ids=lambda c: c.name)
def test_without_the_lab_a_lab_check_is_not_run(check: Check):
    assert run(check, Context(ROOT)).result == "not_run"


# C01 ----------------------------------------------------------------------------------------------

ROUTE = """
@router.get("/v1/invoices/{id}", response_model=m.Invoice)
def read_invoice(call, id):
    with call.transaction() as tx:
        resource, row = load(tx, id)
        %s
        return row
"""
ASKS = 'check(call.principal, "invoice.read", resource, tx)'


def static(body: str) -> dict:
    route = "GET /v1/invoices/{id}"
    sites = c01.call_sites(ROUTE % body)
    return {
        "routes": [{"route": route, "action": "invoice.read"}],
        "population": [route],
        "sites": sites,
    }


@pytest.mark.parametrize(
    "body,want",
    [
        (ASKS, "pass"),
        ("pass", "fail"),
        (ASKS.replace("read", "edit"), "fail"),
        (f"{ASKS}; {ASKS}", "fail"),
        (f"change(tx, 'UPDATE invoice', ())\n        {ASKS}", "fail"),
        (f"return row\n        {ASKS}", "fail"),
        ('check(call.principal, f"invoice.{id}", resource, tx)', "fail"),
    ],
)
def test_c01_call_sites(body: str, want: str):
    assert c01.judge_static(static(body)).result == want


def test_c01_a_route_without_a_function_is_red():
    subject = static(ASKS)
    subject["population"].append("GET /v1/export")
    assert c01.judge_static(subject).result == "fail"


def test_c01_the_matrix_must_cover_the_inventory():
    fact = {"route": "a", "person": "p", "case": "own", "status": 200, "want": [200]}
    subject = {
        "deny_all": [{"route": "a", "status": 403}], "matrix": [fact], "before": 1, "after": 1,
        "population": ["a"],
    }  # fmt: skip
    assert c01.judge_behaviour(subject).result == "pass"
    assert c01.judge_behaviour({**subject, "population": ["a", "b"]}).result == "fail"
    assert c01.judge_behaviour({**subject, "after": 2}).result == "fail"
    let_in = {**subject, "deny_all": [{"route": "a", "status": 200}]}
    assert c01.judge_behaviour(let_in).result == "fail"
    foreign = {**subject, "matrix": [{**fact, "status": 403}]}
    assert c01.judge_behaviour(foreign).result == "fail"


# C02 ----------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "change",
    [
        lambda c: c["tables"][0].update(forced=False),
        lambda c: c["tables"][0].update(policies=c["tables"][0]["policies"] * 2),
        lambda c: c["tables"][0]["policies"][0].update(check="true"),
        lambda c: c["tables"][0].update(owner="payables_app"),
        lambda c: c["bypass"].append("somebody"),
        lambda c: c.update(owned=1),
        lambda c: c.update(memberships=1),
        lambda c: c["rows"]["invoice"].update(without=1),
        lambda c: c["rows"]["invoice"].update(after=1),
        lambda c: c["rows"]["invoice"].update(foreign=1),
    ],
)
def test_c02_each_fault_is_red(change):
    subject = c02.clean()
    assert c02.judge(subject).result == "pass"
    change(subject["catalog"])
    assert c02.judge(subject).result == "fail"


def test_c02_nobody_asked_is_red():
    assert c02.judge({**c02.clean(), "connection": []}).result == "fail"
    empty = c02.clean()
    empty["catalog"] |= {"tables": [], "rows": {}}
    assert c02.judge(empty).result == "error"


# C03 to C05 ---------------------------------------------------------------------------------------


def test_c03_every_action_with_a_state_is_tried():
    assert {f["action"] for f in c03.walk(c03.Memory())} == set(inventory.state_actions(ROOT))
    assert len(inventory.state_actions(ROOT)) == 5


def test_c04_every_forged_token_is_counted():
    subject = c04.planted(Context(ROOT))[0][1]
    assert set(inventory.cases(ROOT, "tokens")) - set(subject["tokens"]) == {"revoked"}
    lost = {**subject, "tokens": {}, "sessions": {}}
    assert c04.judge(lost).result == "fail"


def test_c05_24_keys_shipped_and_22_stored():
    assert len(c05.SHIPPED) == 24
    assert len(c05.STORED) == 22
    subject = c05.clean(Context(ROOT))
    assert len(subject["population"]) == len(subject["decisions"]) == 28
    assert c05.judge({**subject, "shipped": True}).result == "fail"
    assert c05.judge({**subject, "secrets": {}}).result == "fail"
    assert c05.judge({**subject, "texts": {}}).result == "fail"
    few = {**subject, "decisions": subject["decisions"][:10]}
    assert c05.judge(few).tested == 10


def test_c04_static():
    check = next(c for c in EVERY if c.name == "C04 static ci")
    assert run(check, Context(ROOT)).result == "pass"
    source = check.observe(Context(ROOT))["source"]
    for word in ("policy.issuer", "policy.clients", '"lifetime"'):
        lost = "\n".join(x for x in source.splitlines() if word not in x)
        assert c04.judge_static({"source": lost}).result == "fail", word


# C06: T6.16 ---------------------------------------------------------------------------------------


def test_t6_16_a_cut_tail_with_a_rewritten_head_is_found():
    """Dies on EB1: with an anchor from the database, what is left looks whole."""
    whole = c06.made_chain(Context(ROOT))
    assert c06.found(whole) == []
    cut = c06.tampered(whole, "cut")
    assert cut["head"]["hash"] == cut["rows"][-1][3]
    assert c06.found(cut) != []
    assert c06.judge(cut).result == "fail"
    inside = {**cut, "anchors": [cut["head"]]}
    assert c06.found(inside) == [], "with the anchor from inside nothing is wrong"


def test_t6_16_every_tamper_case_is_found():
    whole = c06.made_chain(Context(ROOT))
    for case in inventory.cases(ROOT, "tamper"):
        assert c06.found(c06.tampered(whole, case)), case
    with pytest.raises(ValueError, match="no such case"):
        c06.tampered(whole, "burned")


def test_c06_anchors_that_the_application_can_reach_are_red():
    subject = c06.made_chain(Context(ROOT))
    assert c06.judge(subject).result == "pass"
    subject["catalog"]["anchors_here"] = True
    assert c06.judge(subject).result == "fail"
    assert c06.judge({**c06.made_chain(Context(ROOT)), "anchors": []}).result == "fail"


# C07, C08 -----------------------------------------------------------------------------------------


def test_c07_a_renamed_reason_is_red():
    """What W11 does to today's events: the fixtures stay as they are, R01 sees nothing."""
    cases = c07.fixtures(ROOT)
    assert len(cases) == 12
    lines = cases["R01"]["tp"]
    assert c07.opened(cases["R01"]["text"], "R01", lines)
    renamed = json.loads(json.dumps(lines).replace("other_tenant", "tenant_mismatch"))
    assert not c07.opened(cases["R01"]["text"], "R01", renamed)


def test_c07_a_source_that_was_not_heard_is_red():
    subject = c07._subject(Context(ROOT), {}, {})
    assert (c07.judge(subject).result, c07.judge(subject).tested) == ("pass", 12)
    four = {s: {"heard": True, "alerted": True} for s in ("api", "idp", "respond", "collector")}
    assert c07.judge({**subject, "sources": four}).tested == 16
    four["collector"]["heard"] = False
    assert c07.judge({**subject, "sources": four}).result == "fail"


def test_c08_slow_is_red():
    _, subject, _ = c08.planted(Context(ROOT))[0]
    good = [f for f in subject["cases"] if f["case"] == "approved"]
    assert c08.judge({**subject, "cases": good}).result == "pass"
    late = [{**f, "seconds": 61.0} for f in good]
    assert c08.judge({**subject, "cases": late}).result == "fail"
    assert c08.judge({**subject, "cases": good}).tested == 1


# C09: T6.14, T6.15 --------------------------------------------------------------------------------


def test_t6_14_a_database_60_days_old_is_an_error():
    """Dies on EB2, which accepts a database of any age."""
    got = c09.judge(c09.with_database_of(60))
    assert got.result == "error"
    assert "older than 7 days" in got.notes[0]
    assert c09.judge(c09.with_database_of(7)).result == "pass"
    assert c09.judge(c09.with_database_of(8)).result == "error"


def test_t6_14_a_database_without_a_date_or_from_the_future():
    no_date = c09.clean()
    no_date["docs"] = [replace(d, db_built="") for d in no_date["docs"]]
    assert c09.judge(no_date).result == "error"
    with pytest.raises(ValueError, match="future"):
        c09.judge(c09.with_database_of(-2))


def test_t6_15_the_scan_list_is_what_the_compose_file_and_the_lock_name():
    """Dies on EB3, which leaves the second image out."""
    assert sorted(c09.scan_list(Context(ROOT))) == sorted(inventory.scan_targets(ROOT))
    assert inventory.compose_images(ROOT) == ["a2a-app:main", "postgres:18-alpine"]


def test_t6_15_a_short_list_is_partial(tmp_path: Path):
    from assurance.evidence import digest_of
    from assurance.status import Status, status

    subject = c09.clean()
    subject["targets"] = subject["targets"][:2]
    got = c09.judge(subject)
    assert (got.result, got.population) == ("pass", 2)
    control = gov.controls()["C09"]
    from assurance.collect import record
    from tests.assurance.test_evidence import HERE

    item = record(control, "static", got, HERE, digest_of({}), 1_000)
    answer = status(control.rule, [item.record()], 1_001, digest_of({}), "ci", 3)
    assert answer == Status.PARTIAL


def test_c09_reads_what_the_jobs_wrote(tmp_path: Path):
    now = int(c09.NOW.timestamp())
    for doc in c09.clean()["docs"]:
        (tmp_path / f"{doc.name}.json").write_text(dump(doc))
    ctx = Context(ROOT, findings=tmp_path, now=now)
    subject = c09.observe(ctx)
    subject["decisions"] = []
    assert c09.judge(subject).result == "pass"
    assert run(c09.CHECKS[0], Context(ROOT)).result == "not_run"
    assert run(c09.CHECKS[0], Context(ROOT, findings=tmp_path / "none")).result == "not_run"


def test_c09_a_finding_is_red_one_day_after_its_deadline():
    subject = c09.with_vulnerable_package()
    start = date(2027, 3, 15)
    subject["introduced"] = lambda _: start
    days = triage.allowed_days(subject["docs"][0].findings[0])
    for late, want in ((0, "pass"), (1, "fail")):
        subject["now"] = c09.NOW.replace(year=2027, month=3, day=15) + timedelta(days=days + late)
        subject["docs"] = [replace(d, db_built=subject["now"].isoformat()) for d in subject["docs"]]
        assert c09.judge(subject).result == want


# Named tests --------------------------------------------------------------------------------------


def test_named_tests_run_and_absent_ones_are_not_a_pass():
    counts = named_tests(Context(ROOT), ["T6.16", "T9.99"])
    assert counts["T6.16"] == {"passed": 2, "failed": 0, "skipped": 0}
    assert counts["T9.99"] == {"passed": 0, "failed": 0, "skipped": 0}
    assert judge_tests({"T6.16": counts["T6.16"]}).result == "pass"
    assert judge_tests(counts).result == "not_run"
    assert judge_tests({"T1.01": {"passed": 3, "failed": 1, "skipped": 0}}).result == "fail"
    assert judge_tests({"T1.01": {"passed": 3, "failed": 0, "skipped": 1}}).result == "not_run"
    assert judge_tests({}).result == "error"


# With a database ----------------------------------------------------------------------------------


@pytest.mark.db
def test_t6_08_bad_cases_with_a_database(cluster):
    check = next(c for c in EVERY if c.name == "C01 behaviour ci")
    for name, subject, want in check.planted(Context(ROOT)):
        got = check.judge(subject)
        assert got.result == want, name
        assert any("GET /v1/planted answers 200" in n for n in got.notes)


OWN_ROWS = {
    r["id"]: r
    for r in gov.read(ROOT, "failure_modes.yaml")["rows"]
    if r["set"] == "own" and all(w[0] in "WE" for w in r["off_way"]) and r["red"] != ["inventory"]
}
DB_CHECKS = [c for c in EVERY if c.env == "ci" and c.kind != "static"]


@pytest.mark.db
@pytest.mark.parametrize("check", DB_CHECKS, ids=[c.name for c in DB_CHECKS])
def test_the_fixed_build_passes(check: Check, cluster):
    got = run(check, Context(ROOT))
    assert got.result == "pass", got.notes
    if check.control != "C07":  # no source is paused outside the lab
        assert (
            got.tested
            == got.population
            == gov.read(ROOT, "controls.yaml")["controls"][int(check.control[1:]) - 1]["population"]
        )


@pytest.mark.db
@pytest.mark.parametrize("ident", OWN_ROWS)
def test_every_own_row_that_is_a_patch_turns_red(ident: str, cluster, tmp_path: Path):
    """The row's patches in a temporary copy, in process, on a throwaway database. Nothing listens.

    The kinds that can be checked without the lab must be red, for a live kind its twin in CI. What
    the table prints comes from the row runs and not from here.
    """
    row = OWN_ROWS[ident]
    kinds = {("behaviour" if k == "live" else k) for k in row["red"]}
    script = (
        "import json, sys\nfrom pathlib import Path\nfrom assurance.collect import checks\n"
        "from assurance.run import Context, run\nctx = Context(Path.cwd())\n"
        "made = {c.kind: run(c, ctx) for c in checks(sys.argv[1]) if c.env == 'ci'}\n"
        "print(json.dumps({k: [o.result, *o.notes] for k, o in made.items()}))\n"
    )
    from tools.kill_matrix import environment
    from tools.scanner_compare import tree_at

    tree_at(ROOT, tmp_path, None)
    for name in row["off_way"]:
        patch = ROOT / "weak" / f"{name}.patch"
        subprocess.run(["git", "apply", str(patch)], cwd=tmp_path, check=True)
    done = subprocess.run(
        [sys.executable, "-W", "ignore", "-c", script, row["control"]], cwd=tmp_path, check=False,
        capture_output=True, text=True, env=environment(tmp_path) | {"PYTHONPATH": str(tmp_path)},
    )  # fmt: skip
    assert done.returncode == 0, done.stderr[-500:]
    got = json.loads(done.stdout)
    for kind in kinds:
        assert got[kind][0] in ("fail", "error"), got


# In the lab, started by the owner -----------------------------------------------------------------


def lab() -> Context:
    return Context(ROOT, lab=True)


@pytest.mark.lab
def test_t6_17_rules_on_todays_events_and_paused_sources():
    got = run(next(c for c in checks("C07") if c.env == "lab"), lab())
    assert (got.result, got.tested) == ("pass", 16), got.notes


@pytest.mark.lab
def test_t6_18_the_catalog_and_one_connection():
    """Red under DR1 and W03, and still red after the undo: the row runs of C02 show that."""
    got = run(next(c for c in checks("C02") if c.env == "lab"), lab())
    assert (got.result, got.tested) == ("pass", 8), got.notes


@pytest.mark.lab
def test_t6_19_three_containments():
    got = run(next(c for c in checks("C08") if c.env == "lab"), lab())
    assert (got.result, got.tested) == ("pass", 3), got.notes
