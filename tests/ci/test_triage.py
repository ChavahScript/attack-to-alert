"""T5.05: suppressions, deadlines, secrets (TESTING 7, GOVERNANCE 5 and 8.3)."""

from __future__ import annotations

from datetime import date, timedelta
from pathlib import Path

import pytest
import yaml

from assurance import triage
from assurance.findings import Document, Finding, dump
from assurance.triage import Decision, allowed_days, decisions

ROOT = Path(__file__).resolve().parents[2]
TODAY = date(2027, 3, 29)
VULN = Finding("vulnerability", "GHSA-1", "pyjwt", "uv.lock")
SECRET = Finding("secret", "github-pat", "a.py@0dd671051cfd", "history")


def doc(*found: Finding, name: str = "deps") -> Document:
    return Document(name, "x 1", "uv.lock", "packages", 9, 1, len(found), "", found)


def decided(finding: Finding, **changes) -> Decision:
    base = {
        "finding": finding.key, "decision": "accept", "reason": "r", "owner": "owner",
        "opened": TODAY - timedelta(days=10), "expires": TODAY + timedelta(days=10),
    }  # fmt: skip
    return Decision(**(base | changes))


def said(found, made=(), days_ago: int = 0) -> list[str]:
    since = TODAY - timedelta(days=days_ago)
    return triage.triage([doc(*found)], list(made), TODAY, lambda _: since)


@pytest.mark.parametrize(
    "kev,automatable,impact,days",
    [
        (True, True, "total", 3),  # row 9
        (True, True, "partial", 14),  # row 10
        (True, False, "total", 14),  # row 11
        (True, False, "partial", 14),  # row 12
        (False, True, "total", 60),  # row 13
        (False, True, "partial", 60),  # row 14
        (False, False, "total", 90),  # row 15
        (False, False, "partial", 90),  # row 16
    ],
)
def test_t5_05_deadlines_are_rows_9_to_16(kev, automatable, impact, days):
    found = Finding(
        "vulnerability", "x", "p", "uv.lock", kev=kev, automatable=automatable, impact=impact
    )
    assert allowed_days(found) == days
    assert said([found], days_ago=days) == []
    assert "no dated decision" in said([found], days_ago=days + 1)[0]


def test_t5_05_missing_points_count_as_automatable_no_and_impact_total():
    assert (VULN.automatable, VULN.impact, allowed_days(VULN)) == (False, "total", 90)


def test_t5_05_a_secret_has_no_time_at_all():
    assert allowed_days(SECRET) == 0
    assert said([SECRET], days_ago=0) == [f"{SECRET.key}: a secret without a decision"]
    assert said([SECRET], [decided(SECRET)]) == []


def test_t5_05_a_decision_holds_until_its_date():
    late = said([VULN], [decided(VULN, expires=TODAY - timedelta(days=1))], days_ago=200)
    assert len(late) == 2
    assert "expired" in late[0]
    assert "no dated decision" in late[1]
    assert said([VULN], [decided(VULN, expires=TODAY)], days_ago=200) == []


def test_t5_05_a_decision_about_another_target_does_not_count():
    other = Finding("vulnerability", "GHSA-1", "pyjwt", "a2a-app:main")
    found = said([VULN], [decided(other)], days_ago=200)
    assert any("no scanner reports it" in p for p in found)
    assert any("no dated decision" in p for p in found)


def test_the_clock_starts_when_it_is_public_and_here():
    published = Finding("vulnerability", "x", "p", "uv.lock", published="2027-03-01")
    assert said([published], days_ago=2_000) == []
    old = Finding("vulnerability", "x", "p", "uv.lock", published="2020-01-01")
    assert said([old], days_ago=5) == []
    assert len(said([old], days_ago=91)) == 1


@pytest.mark.parametrize(
    "changes",
    [
        {"owner": ""},
        {"owner": None},
        {"reason": ""},
        {"expires": None},
        {"expires": "soon"},
        {"expires": date(2027, 7, 1)},
        {"expires": date(2027, 1, 1)},
        {"decision": "ignore"},
        {"note": "more"},
    ],
    ids=str,
)
def test_t5_05_a_suppression_must_be_complete(changes):
    entry = {
        "finding": VULN.key, "decision": "accept", "reason": "r", "owner": "owner",
        "opened": date(2027, 3, 1), "expires": date(2027, 5, 30),
    }  # fmt: skip
    assert decisions({"decisions": [entry]})[1] == []
    good, problems = decisions({"decisions": [entry | changes]})
    assert (good, len(problems)) == ([], 1)


def test_the_file_of_this_repository():
    raw = yaml.safe_load((ROOT / "suppressions.yaml").read_text(encoding="utf-8"))
    made, problems = decisions(raw)
    assert problems == []
    today = date.today()  # noqa: DTZ011 - a day of the calendar, not a moment
    assert [d.finding for d in made if d.expires < today] == []
    assert not any(d.decision == "accept" for d in made), "acceptances are typed by the owner"


def write(folder: Path, *docs: Document) -> None:
    for item in docs:
        (folder / f"{item.name}.json").write_text(dump(item))


def test_the_command(tmp_path: Path, capsys):
    (tmp_path / "findings").mkdir()
    (tmp_path / "suppressions.yaml").write_text("decisions: []\n")
    (tmp_path / "uv.lock").write_text('[[package]]\nname = "pyjwt"\nversion = "2.15.1"\n')
    base = ["--root", str(tmp_path), "--findings", str(tmp_path / "findings")]
    assert triage.main(base) == 1
    assert "0 documents read" in capsys.readouterr().out
    write(tmp_path / "findings", doc())
    assert triage.main([*base, "--expect", "deps"]) == 0
    assert "1 documents, 0 of 0 findings read" in capsys.readouterr().out
    assert triage.main([*base, "--expect", "deps,secrets"]) == 1
    assert "no findings document of secrets" in capsys.readouterr().out
    # Not a git repository here: when it came is not known, so it is past its deadline.
    write(tmp_path / "findings", doc(VULN))
    assert triage.main(base) == 1
    assert "due 1970-04-01, no dated decision" in capsys.readouterr().out
    (tmp_path / "findings" / "deps.json").write_text(
        dump(doc(VULN)).replace('"written": 1', '"written": 2')
    )
    assert triage.main(base) == 65


def test_blame_finds_the_day_a_package_came():
    day = triage.blame(ROOT)(VULN)
    assert day > date(2026, 1, 1)
    nowhere = Finding("vulnerability", "x", "no-such-package", "uv.lock")
    assert triage.blame(ROOT)(nowhere) == date(1970, 1, 1)
    image = Finding("vulnerability", "x", "openssl", "postgres:18-alpine")
    assert triage.blame(ROOT)(image) > date(2026, 1, 1)
    app = Finding("vulnerability", "x", "openssl", "a2a-app:main")
    assert triage.blame(ROOT)(app) > date(2026, 1, 1)
