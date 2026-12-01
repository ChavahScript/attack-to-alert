"""T6.07: the evidence schema, `env: local`, the digest (SPEC 12.1)."""

from __future__ import annotations

import json
from dataclasses import asdict, replace
from pathlib import Path

import pytest

from assurance import evidence, gov, pull
from assurance.collect import Place, place, record
from assurance.gov import Invalid
from assurance.run import Outcome
from assurance.status import Status, status

ROOT = Path(__file__).resolve().parents[2]
VECTOR = {
    "payables/authz.py": b"allow\n",
    "tests/security/test_authz.py": b"assert\n",
}
DIGEST = "4afc854a9f685567c0d9c708d6f7954977cd0730d9a6747d6869fca6c415f9da"
COMMIT = "a" * 40
HERE = Place("ci", COMMIT, "https://ci.example/actions/runs/1")


C01 = gov.controls()["C01"]


def made(**changes) -> dict:
    control = C01
    outcome = Outcome("pass", 14, 14, ("note",))
    item = record(control, "behaviour", outcome, HERE, DIGEST, 1_000)
    return json.loads(json.dumps(asdict(item))) | changes


def test_t6_07_digest_vector():
    assert evidence.digest_of(VECTOR) == DIGEST
    assert evidence.digest_of(dict(reversed(VECTOR.items()))) == DIGEST


def test_t6_07_digest_of_files(tmp_path: Path):
    for name, data in VECTOR.items():
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_bytes(data)
    assert evidence.digest(tmp_path, ["payables/*.py", "tests/**/*.py"]) == DIGEST
    assert evidence.digest(tmp_path, ["payables/*.py", "payables/authz.py", "tests/**/*.py"]) == (
        DIGEST
    )
    with pytest.raises(Invalid, match="matches no file"):
        evidence.digest(tmp_path, ["payables/*.py", "weak/*.patch"])


def test_t6_07_the_lab_id_is_part_of_it():
    first, second = (evidence.digest_of(VECTOR, lab) for lab in ("0011", "0012"))
    assert len({DIGEST, first, second}) == 3


def test_every_control_has_a_digest():
    seen = {evidence.digest(ROOT, c.paths) for c in gov.controls().values()}
    assert len(seen) == 9


def test_t6_07_a_record_round_trips(tmp_path: Path):
    path = evidence.write(tmp_path, evidence.validate(made()))
    assert path.parent.name == "C01"
    assert evidence.read_all(tmp_path) == [evidence.validate(made())]
    with pytest.raises(FileExistsError):
        evidence.write(tmp_path, evidence.validate(made()))


@pytest.mark.parametrize(
    "changes",
    [
        {"kind": "inventory"},
        {"result": "green"},
        {"env": "laptop"},
        {"at": 1.0},
        {"at": True},
        {"population": -1},
        {"tested": 15},
        {"digest": "x"},
        {"commit": "main"},
        {"run_url": ""},
        {"population": 0, "tested": 0},
        {"control": "C1"},
        {"id": "../x"},
        {"artefacts": [{"path": "x"}]},
        {"status": "PASSING"},
    ],
    ids=str,
)
def test_t6_07_what_the_schema_refuses(changes):
    with pytest.raises(Invalid):
        evidence.validate(made(**changes))


def test_t6_07_a_missing_field_is_refused():
    raw = made()
    del raw["tested"]
    with pytest.raises(Invalid):
        evidence.validate(raw)


def test_a_record_in_the_wrong_folder_is_refused(tmp_path: Path):
    (tmp_path / "C02").mkdir()
    (tmp_path / "C02" / f"{made()['id']}.json").write_text(json.dumps(made()))
    with pytest.raises(Invalid, match="another control"):
        evidence.read_all(tmp_path)


def test_t6_07_local_never_counts():
    control = gov.controls()["C01"]
    item = evidence.validate(made(env="local", run_url=""))
    for env in ("ci", "lab", "local"):
        got = status(control.rule, [item.record()], 2_000, DIGEST, env, 14)
        assert got == Status.NOT_EVIDENCED


# Where a record may say it comes from

CI = {
    "GITHUB_ACTIONS": "true",
    "GITHUB_SERVER_URL": "https://ci.example",
    "GITHUB_REPOSITORY": "o/r",
    "GITHUB_RUN_ID": "7",
}


@pytest.fixture
def repository(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    import subprocess

    def git(*args: str) -> str:
        identity = ["-c", "user.name=x", "-c", "user.email=x@users.noreply.github.com"]
        command = ["git", "-C", str(tmp_path), *identity, *args]
        return subprocess.run(command, check=True, capture_output=True, text=True).stdout.strip()

    git("init", "-q")
    (tmp_path / "a").write_text("1")
    git("add", "a")
    git("commit", "-q", "-m", "one")
    return tmp_path, git


def test_ci_only_in_a_clean_ci_run(repository):
    root, git = repository
    head = git("rev-parse", "HEAD")
    good = place(root, "ci", CI | {"GITHUB_SHA": head}, lambda: "")
    assert (good.env, good.run_url) == ("ci", "https://ci.example/o/r/actions/runs/7")
    assert place(root, "ci", {}, lambda: "").env == "local"
    assert place(root, "ci", CI | {"GITHUB_SHA": "b" * 40}, lambda: "").env == "local"
    (root / "a").write_text("2")
    assert place(root, "ci", CI | {"GITHUB_SHA": head}, lambda: "").env == "local"


def test_lab_only_if_the_lab_answered_and_the_tree_is_clean(repository):
    root, _ = repository
    assert place(root, "lab", CI, lambda: "0011").env == "lab"
    assert place(root, "lab", CI, lambda: "").env == "local"
    (root / "b").write_text("untracked")
    assert place(root, "lab", CI, lambda: "0011").env == "local"


def test_pulled_evidence_is_checked(repository, monkeypatch: pytest.MonkeyPatch):
    root, git = repository
    head = git("rev-parse", "HEAD")
    control = C01
    monkeypatch.setattr(gov, "controls", lambda *_: {"C01": replace(control, paths=("a",))})
    digest = evidence.digest_of({"a": b"1"})
    good = evidence.validate(made(commit=head, digest=digest))
    assert pull.problem(root, good, "1") == ""
    assert pull.problem(root, good, "2") == "another run"
    assert pull.problem(root, replace(good, digest="0" * 64), "1") == "another digest"
    assert pull.problem(root, replace(good, commit="b" * 40), "1") == "unknown commit"
    assert pull.problem(root, replace(good, env="lab"), "1") == "env is lab"
    assert pull.problem(root, replace(good, control="C99"), "1") == "unknown control"


def test_kept_evidence_is_written_once(repository, monkeypatch, tmp_path_factory):
    root, git = repository
    control = C01
    monkeypatch.setattr(gov, "controls", lambda *_: {"C01": replace(control, paths=("a",))})
    item = evidence.validate(
        made(commit=git("rev-parse", "HEAD"), digest=evidence.digest_of({"a": b"1"}))
    )
    folder = tmp_path_factory.mktemp("download")
    evidence.write(folder, item)
    assert pull.keep(root, folder, "1") == (1, [])
    assert pull.keep(root, folder, "1") == (0, [])
