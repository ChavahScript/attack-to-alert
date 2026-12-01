"""T5.01, T5.02, T5.06: each scanner's output read, planted and empty (TESTING 7).

`recorded/` holds outputs of the pinned versions: semgrep, pip-audit, zizmor and gitleaks as they
printed them on 2026-12-01, shortened; osv-scanner and grype written by hand in their documented
form. The jobs run the same planted and empty targets through the real tools (`self-test`).
"""

from __future__ import annotations

import json
import shutil
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from assurance import findings, inventory, scan
from assurance.findings import Document, NothingScanned

ROOT = Path(__file__).resolve().parents[2]
RECORDED = Path(__file__).parent / "recorded"
NOW = datetime(2027, 3, 29, tzinfo=UTC)


def raw(name: str) -> Any:
    return json.loads((RECORDED / f"{name}.json").read_text(encoding="utf-8"))


def log(name: str) -> str:
    return (RECORDED / f"{name}.log").read_text(encoding="utf-8")


def made(tool: str, kind: str) -> Document:
    match tool:
        case "semgrep":
            return findings.semgrep("semgrep-own", raw(f"semgrep-{kind}"))
        case "pip-audit":
            return findings.pip_audit(raw(f"pip-audit-{kind}"), 1, NOW, "2.10.1")
        case "osv":
            return findings.osv(raw(f"osv-{kind}"), 1, NOW, "2.7.1")
        case "grype":
            return findings.grype("image", "x", raw(f"grype-{kind}"), raw(f"sbom-{kind}"), 1)
        case "gitleaks":
            report = raw("gitleaks-planted") if kind == "planted" else []
            return findings.gitleaks(report, log(f"gitleaks-{kind}"), 1, "8.30.1")
        case "zizmor":
            report = raw("zizmor-planted") if kind == "planted" else []
            return findings.zizmor(report, int(kind == "planted"), 1, "1.33.1")
    raise AssertionError(tool)


TOOLS = {
    "semgrep": "SG1", "pip-audit": "pyjwt", "osv": "pyjwt", "grype": "pyjwt",
    "gitleaks": "github-pat", "zizmor": "unpinned-uses",
}  # fmt: skip


@pytest.mark.parametrize("tool", TOOLS)
def test_t5_01_the_planted_finding_is_found(tool: str):
    doc = made(tool, "planted")
    assert doc.scanned >= 1
    assert any(TOOLS[tool] in (f.id, f.place) for f in doc.findings)
    assert findings.parse(findings.dump(doc)) == doc


@pytest.mark.parametrize("tool", TOOLS)
def test_t5_02_an_empty_target_is_refused(tool: str):
    with pytest.raises(NothingScanned, match="0 "):
        made(tool, "empty")


def test_t5_02_less_than_expected_is_refused():
    with pytest.raises(NothingScanned, match="61 wanted"):
        findings.pip_audit(raw("pip-audit-planted"), 61, NOW, "2.10.1")
    with pytest.raises(NothingScanned):
        findings.zizmor([], 2, 3, "1.33.1")


def test_t5_02_a_document_of_nothing_cannot_be_read_back():
    doc = made("osv", "planted")
    text = findings.dump(doc).replace('"scanned": 2', '"scanned": 0')
    with pytest.raises(NothingScanned):
        findings.parse(text)


def test_t5_02_a_lost_finding_is_noticed():
    doc = made("osv", "planted")
    raw_doc = json.loads(findings.dump(doc))
    raw_doc["findings"] = []
    with pytest.raises(ValueError, match="1 were written"):
        findings.parse(json.dumps(raw_doc))


def test_t5_02_semgrep_errors_are_errors():
    broken = raw("semgrep-planted") | {"errors": [{"level": "error", "message": "bad rule"}]}
    with pytest.raises(ValueError, match="bad rule"):
        findings.semgrep("semgrep-own", broken)


def test_t5_02_every_job_has_a_planted_and_an_empty_target():
    assert set(scan.JOBS) == {
        "semgrep-own", "semgrep-stock", "deps-pip-audit", "deps-osv", "image", "secrets",
        "workflows",
    }  # fmt: skip
    source = (ROOT / "assurance" / "scan.py").read_text(encoding="utf-8")
    for job in scan.JOBS.values():
        assert job.tests
        names = [t.__name__ for t in job.tests]
        bodies = [source.partition(f"def {n}(")[2].partition("\ndef ")[0] for n in names]
        assert any("must_refuse(" in b for b in bodies), names
        assert any("raise AssertionError" in b for b in bodies), names


def test_must_refuse():
    def empty() -> Document:
        raise NothingScanned("0 files")

    scan.must_refuse(empty)
    with pytest.raises(AssertionError, match="empty target was accepted"):
        scan.must_refuse(lambda: made("osv", "planted"))


def test_t5_06_the_sbom_lists_the_packages_of_the_lock():
    locked = inventory.locked_packages(ROOT)
    parts = [
        {"type": "library", "name": n.replace("-", "_"), "purl": f"pkg:pypi/{n}"} for n in locked
    ]
    assert len(locked) > 20
    assert findings.missing_packages({"components": parts}, locked) == []
    assert findings.missing_packages({"components": parts[1:]}, locked) == [locked[0]]
    assert findings.missing_packages(raw("sbom-empty"), locked) == locked


def test_t5_06_files_and_the_operating_system_are_no_packages():
    assert findings.components(raw("sbom-planted")) == {"pyjwt"}


def test_every_locked_package_is_audited_whatever_its_platform():
    text = scan.exported(ROOT)
    names = [x.partition("==")[0] for x in text.splitlines() if x[:1].isalnum()]
    assert sorted(names) == inventory.locked_packages(ROOT)
    assert ";" not in text
    assert text.count("--hash=sha256:") >= len(names)


def test_age_of_a_database():
    doc = made("grype", "planted")
    assert findings.age_days(doc, NOW) == pytest.approx(0.83, abs=0.01)
    with pytest.raises(ValueError, match="future"):
        findings.age_days(doc, NOW - timedelta(days=30))


def test_grype_must_say_how_old_its_database_is():
    silent = raw("grype-planted") | {"descriptor": {"version": "0.122.1"}}
    with pytest.raises(ValueError, match="how old"):
        findings.grype("image", "x", silent, raw("sbom-planted"), 1)


def test_the_secret_itself_is_never_copied():
    report = [{**r, "Secret": "PLANTED", "Match": "PLANTED"} for r in raw("gitleaks-planted")]
    assert "PLANTED" not in findings.dump(
        findings.gitleaks(report, log("gitleaks-planted"), 1, "x")
    )


def test_a_download_with_another_hash_is_refused(monkeypatch, tmp_path: Path):
    import httpx

    class Answer:
        content = b"not the scanner"

        def raise_for_status(self) -> None: ...

    monkeypatch.setattr(httpx, "get", lambda *_, **__: Answer())
    monkeypatch.setenv("A2A_SCANNERS", str(tmp_path))
    with pytest.raises(ValueError, match="another hash"):
        scan.fetch(["gitleaks"])
    assert not list(tmp_path.iterdir())


def test_the_own_rules_block(tmp_path: Path):
    path = tmp_path / "doc.json"
    path.write_text(findings.dump(made("semgrep", "planted")))
    assert scan.main(["none", str(path)]) == 1
    clean = findings.document("semgrep-own", "semgrep 1", "repository", "files", 3, [])
    path.write_text(findings.dump(clean))
    assert scan.main(["none", str(path)]) == 0


# With the real tools, where they are installed ----------------------------------------------------

LOCAL = {"semgrep-own": "semgrep", "secrets": "gitleaks", "workflows": "zizmor"}


@pytest.mark.parametrize("job", LOCAL)
def test_real_tool_planted_and_empty(job: str):
    if not (shutil.which(LOCAL[job]) or (scan.scanners() / LOCAL[job]).exists()):
        pytest.skip(f"{LOCAL[job]} is not installed here; the job scan.yml runs it")
    for test in scan.JOBS[job].tests:
        test(ROOT)
