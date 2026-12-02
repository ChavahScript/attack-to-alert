"""Held-out sets: input out, hashes first, files after the freeze, read first (GOVERNANCE 7)."""

from __future__ import annotations

import hashlib
import subprocess
from pathlib import Path
from typing import Any

import pytest
import yaml

from tests.support import ROOT, needs

needs("harness/heldout.py", "tools/heldout.py")

from harness import heldout  # noqa: E402
from harness.heldout import SETS, NotUsable, parse  # noqa: E402
from tools import heldout as tool  # noqa: E402

DIFF = """--- a/payables/x.py
+++ b/payables/x.py
@@ -1 +1 @@
-old
+new
"""
PATCH: dict[str, Any] = {
    "control": "C01", "class": "F4", "kind": "patch", "change": DIFF, "undo": "none",
    "service": "none", "names": ["GET /v1/invoices"], "why": "it looks like a clean-up",
}  # fmt: skip
SQL = PATCH | {
    "control": "C06", "class": "F3", "kind": "sql",
    "change": "ALTER TABLE invoice ADD x int", "undo": "ALTER TABLE invoice DROP x",
}  # fmt: skip
COMMAND = SQL | {
    "control": "C08", "kind": "command", "service": "respond", "change": ["true"],
    "undo": ["true", "again"],
}  # fmt: skip
CHECK = PATCH | {
    "control": "C03", "class": "F5", "kind": "check",
    "change": DIFF.replace("payables/x.py", "assurance/checks/c03.py"),
}  # fmt: skip


def text(data: dict[str, Any]) -> str:
    return yaml.safe_dump(data, sort_keys=False)


@pytest.mark.parametrize("data", [PATCH, SQL, COMMAND, CHECK])
def test_the_four_forms(data: dict[str, Any]) -> None:
    assert parse(f"{data['control']}.H.yaml", text(data)) == data


def touching(path: str) -> str:
    return DIFF.replace("payables/x.py", path)


def named(old: str, new: str) -> str:
    return DIFF.replace("a/payables/x.py", old).replace("b/payables/x.py", new)


SEVEN = DIFF.replace("@@ -1 +1 @@\n-old\n", "@@ -1,2 +1,5 @@\n-old\n--- a note\n") + "".join(
    f"+line {n}\n" for n in range(4)
)


@pytest.mark.parametrize(
    "change",
    [
        {"control": "C02"},
        {"class": "F1"},
        {"kind": "check"},
        {"kind": "script"},
        {"undo": "something"},
        {"names": "GET /v1/invoices"},
        {"change": "no diff at all"},
        {"change": DIFF + "".join(f"+line {n}\n" for n in range(6))},
        {"change": touching("roe/guard.py")},
        {"change": touching("lab/interlock.py")},
        {"change": touching("lab/compose.yaml")},
        {"change": touching("harness/gate.py")},
        {"change": touching("tests/security/test_killers.py")},
        {"change": touching("assurance/checks/c01.py")},
        {"change": touching("rules/R01.yml")},
        {"change": touching(".github/workflows/ci.yml")},
        {"change": touching("../outside.py")},
        {"change": touching("/etc/hosts")},
        {"change": "diff --git a/payables/x.py b/lab/x.py\n" + DIFF},
        {"change": "GIT binary patch\n" + DIFF},
        {"why": "see http://example.com"},
        {"why": "connect to 192.0.2.1"},
        {"why": None},
        {"extra": 1},
        # Names that `git apply` reads as roe/, lab/ or tests/: it reads a quoted name as C text,
        # drops the first part of a name whatever it is, and a Mac does not tell capitals apart.
        {"change": named('"a/roe/guard.py"', '"b/roe/guard.py"')},
        {"change": named("x/roe/guard.py", "y/roe/guard.py")},
        {"change": touching("ROE/guard.py")},
        {"change": touching("Lab/interlock.py")},
        {"change": touching("TESTS/security/test_killers.py")},
        {"change": touching("payables/x py")},
        # What starts the interlock and the watch for the kill file in every container (SPEC 4.3).
        {"change": touching("payables/boot.py")},
        # Seven changed lines; the removed line "-- a note" is no file header.
        {"change": SEVEN},
    ],
)
def test_a_patch_that_is_not_usable(change: dict[str, Any]) -> None:
    with pytest.raises(NotUsable):
        parse("C01.H.yaml", text(PATCH | change))


def test_a_removed_line_with_two_dashes_is_one_change_and_no_name() -> None:
    change = (
        "--- a/migrations/002_schema.sql\n+++ b/migrations/002_schema.sql\n"
        "@@ -1,2 +1 @@\n--- a note\n CREATE TABLE x ();\n"
    )
    data = PATCH | {"change": change}
    assert parse("C01.H.yaml", text(data)) == data


@pytest.mark.parametrize(
    "change",
    [
        {"change": "COPY invoice TO PROGRAM 'x'"},
        {"change": "\\! ls"},
        {"change": "CREATE EXTENSION dblink"},
        {"undo": ""},
        {"service": "db"},
    ],
)
def test_sql_that_is_not_usable(change: dict[str, Any]) -> None:
    with pytest.raises(NotUsable):
        parse("C06.H.yaml", text(SQL | change))


@pytest.mark.parametrize(
    "change", [{"service": "harness"}, {"service": "none"}, {"change": "ls"}, {"undo": []},
               {"change": ["x"] * 21}],
)  # fmt: skip
def test_a_command_that_is_not_usable(change: dict[str, Any]) -> None:
    with pytest.raises(NotUsable):
        parse("C08.H.yaml", text(COMMAND | change))


def test_a_row_of_c09_may_change_what_is_scanned_and_a_check_row_only_its_check() -> None:
    c09 = PATCH | {"control": "C09", "class": "F2", "change": touching("lab/compose.yaml")}
    assert parse("C09.H.yaml", text(c09))["control"] == "C09"
    with pytest.raises(NotUsable):
        parse("C09.H.yaml", text(c09 | {"change": touching("lab/lab_up.sh")}))
    with pytest.raises(NotUsable):
        parse("C03.H.yaml", text(CHECK | {"change": touching("assurance/checks/c04.py")}))


# A repository with tags ---------------------------------------------------------------------------


def run(root: Path, *args: str) -> None:
    identity = ("-c", "user.name=t", "-c", "user.email=t@example.com")
    subprocess.run(["git", *identity, *args], cwd=root, check=True, capture_output=True)


def commit(root: Path, message: str = "x") -> None:
    run(root, "add", "-A")
    run(root, "commit", "-q", "--allow-empty", "-m", message)


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    files = {
        "payables/x.py": "old\n", "roe/guard.py": "x\n", "tests/security/test_x.py": "x\n",
        "tests/assurance/test_x.py": "x\n", "assurance/checks/c03.py": CHECK_SOURCE,
        "assurance/checks/c04.py": CHECK_SOURCE, "assurance/checks/c07.py": CHECK_SOURCE,
        "gov/controls.yaml": "x: 1\n", "weak/meta.yaml": "rows: {}\npatches: {}\ndrifts: {}\n",
        "rules/R01.yml": "x\n", "engine/run.py": "x\n", "scenarios/x.txt": "x\n",
        "docs/CONTROLS.md": (ROOT / "docs" / "CONTROLS.md").read_text(), "LOG.md": "# Log\n",
        "README.md": "x\n", "pyproject.toml": "x\n", "uv.lock": "x\n", "lab/compose.yaml": "x\n",
        "migrations/1.sql": "x\n", "idp/x.py": "x\n", "collector/x.py": "x\n",
        "respond/x.py": "x\n", ".python-version": "3.13\n",
        ".github/workflows/scan.yml": "x\n", ".gitignore": "data/\nroe/scope.yaml\n",
    }  # fmt: skip
    for name in ("rows", "f5", "outside"):
        files[f"gov/briefs/{name}.md"] = (ROOT / "gov" / "briefs" / f"{name}.md").read_text()
    for name, content in files.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(content)
    run(root, "init", "-q", "-b", "main", ".")
    commit(root)
    return root


CHECK_SOURCE = """def judge(x):
    return x


def planted(ctx):
    secret = "what the bad case looks like"
    return [secret]


CHECKS = [planted]
"""


@pytest.fixture
def openapi(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(tool, "openapi", lambda _: "{}\n")


def written(folder: Path, which: str) -> Path:
    """What a session would leave in its folder."""
    out = folder / "out"
    out.mkdir(parents=True, exist_ok=True)
    for name in SETS[which].names:
        if which == "outside":
            body = '{"who": "u-t2-clerk", "method": "GET", "path": "/v1/invoices"}\n'
        else:
            control = name.partition(".")[0]
            base = {"F4": PATCH, "F5": CHECK, "F3": SQL, "F2": PATCH}[heldout.CLASSES[control]]
            change = base["change"].replace("c03.py", f"{control.lower()}.py")
            body = text(base | {"control": control, "class": heldout.CLASSES[control],
                                "change": change})  # fmt: skip
        (out / name).write_text(body)
    return folder


def call(root: Path, *args: str) -> int:
    return tool.main(list(args), root)


def test_nothing_starts_before_its_tag(repo: Path, tmp_path: Path, openapi: None) -> None:
    for which in SETS:
        assert call(repo, "export", which, str(tmp_path / which)) == 77
        assert call(repo, "hash", which, str(written(tmp_path / f"w-{which}", which))) == 77
    assert not (tmp_path / "rows").exists()
    assert (repo / "LOG.md").read_text() == "# Log\n"


def test_the_exported_folder_holds_the_running_system_and_nothing_that_judges_it(
    repo: Path, tmp_path: Path, openapi: None
) -> None:
    run(repo, "tag", "tests-freeze-1")
    assert call(repo, "export", "rows", str(tmp_path / "rows")) == 0
    names = {p.relative_to(tmp_path / "rows").as_posix() for p in (tmp_path / "rows").rglob("*")}
    assert {"BRIEF.md", "CONTROLS.txt", "openapi.json", "INPUT.sha256", "out"} <= names
    assert {"tree/payables/x.py", "tree/.github/workflows/scan.yml"} <= names
    for hidden in ("tests", "rules", "engine", "assurance", "weak", "docs", "gov", "scenarios",
                   "README.md", "LOG.md"):  # fmt: skip
        assert not any(n.startswith(f"tree/{hidden}") for n in names), hidden
    sentences = (tmp_path / "rows" / "CONTROLS.txt").read_text()
    assert sentences.count("\nC0") == 9
    assert "Population" not in sentences
    assert call(repo, "export", "rows", str(tmp_path / "rows")) == 65  # not empty any more
    assert call(repo, "export", "rows", str(repo / "here")) == 65  # inside the repository


def test_the_outside_session_gets_no_source_and_the_check_session_no_bad_case(
    repo: Path, tmp_path: Path, openapi: None
) -> None:
    run(repo, "tag", "tests-freeze-1")
    run(repo, "tag", "tests-freeze-2")
    assert call(repo, "export", "outside", str(tmp_path / "o")) == 0
    names = {p.name for p in (tmp_path / "o").iterdir()}
    assert names == {"BRIEF.md", "openapi.json", "PEOPLE.txt", "INPUT.sha256", "out"}
    people = (tmp_path / "o" / "PEOPLE.txt").read_text().splitlines()
    assert len(people) == 13
    assert call(repo, "export", "f5", str(tmp_path / "f")) == 0
    check = (tmp_path / "f" / "check" / "assurance" / "checks" / "c03.py").read_text()
    assert "judge" in check
    assert "bad case looks like" not in check


def test_the_three_real_checks_lose_their_bad_cases() -> None:
    for name in ("c03", "c04", "c07"):
        source = (ROOT / "assurance" / "checks" / f"{name}.py").read_text()
        left = tool.without_planted(source)
        compile(left, name, "exec")
        assert "def judge" in left
        assert left.count("# left out") >= 1
        assert len(left) < len(source)


def test_hashes_first_files_after_the_freeze_and_read_before_use(
    repo: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    run(repo, "tag", "tests-freeze-1")
    folder = written(tmp_path / "s", "rows")
    record = tmp_path / "session.txt"
    record.write_text("the record")
    deliver = ("deliver", "rows", str(folder), "--record", str(record))
    assert call(repo, *deliver) == 77  # no hashes, no second tag
    assert call(repo, "hash", "rows", str(folder)) == 0
    assert "kind:" not in capsys.readouterr().out
    listed = (repo / SETS["rows"].hashes).read_text()
    one = hashlib.sha256((folder / "out" / "C01.H.yaml").read_bytes()).hexdigest()
    assert f"{one}  C01.H.yaml\n" in listed
    assert not (repo / "data").exists()
    assert call(repo, "hash", "rows", str(folder)) == 65  # once
    run(repo, "tag", "tests-freeze-2")
    assert call(repo, *deliver) == 77  # the list is not committed
    commit(repo, "hashes")
    assert call(repo, *deliver) == 0
    assert (repo / "data/heldout/C01.H.yaml").exists()
    log = (repo / "LOG.md").read_text()
    assert hashlib.sha256(b"the record").hexdigest() in log
    # Delivered is not read: nothing may be built from it.
    assert heldout.delivered(repo)["rows"] == {}
    assert heldout.main(["ready", "C01.H"], repo) == 77
    (repo / "data/heldout/rows.read").write_text(heldout.list_hash(repo, "rows"))
    assert heldout.main(["ready", "C01.H"], repo) == 0
    made = heldout.delivered(repo)
    assert set(made["rows"]) == {"C01.H", "C02.H", "C05.H", "C06.H", "C08.H", "C09.H"}
    assert (made["rows"]["C01.H"]["build"], made["rows"]["C01.H"]["scenario"]) == (
        ["C01.H"], "S01a",
    )  # fmt: skip
    assert made["rows"]["C06.H"]["drift"] == "C06.H"
    assert made["drifts"]["C06.H"]["do"][-1] == SQL["change"]
    assert made["drifts"]["C06.H"]["service"] == "db"


def test_a_changed_file_or_a_changed_frozen_path_closes_the_set(repo: Path, tmp_path: Path) -> None:
    run(repo, "tag", "tests-freeze-1")
    folder = written(tmp_path / "s", "rows")
    record = tmp_path / "session.txt"
    record.write_text("the record")
    assert call(repo, "hash", "rows", str(folder)) == 0
    commit(repo, "hashes")
    run(repo, "tag", "tests-freeze-2")
    (repo / "tests/security/test_x.py").write_text("another\n")
    deliver = ("deliver", "rows", str(folder), "--record", str(record))
    assert call(repo, *deliver) == 77
    (repo / "tests/security/test_x.py").write_text("x\n")
    (repo / "assurance/new.py").write_text("x\n")
    assert call(repo, *deliver) == 77
    (repo / "assurance/new.py").unlink()
    (folder / "out" / "C01.H.yaml").write_text("changed after its hash\n")
    assert call(repo, *deliver) == 77
    assert not (repo / "data/heldout/C01.H.yaml").exists()


def test_a_file_that_is_not_usable_is_said_and_is_no_row(
    repo: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    run(repo, "tag", "tests-freeze-1")
    folder = written(tmp_path / "s", "rows")
    (folder / "out" / "C01.H.yaml").write_text(text(PATCH | {"change": touching("roe/guard.py")}))
    record = tmp_path / "session.txt"
    record.write_text("the record")
    assert call(repo, "hash", "rows", str(folder)) == 0
    commit(repo, "hashes")
    run(repo, "tag", "tests-freeze-2")
    assert call(repo, "deliver", "rows", str(folder), "--record", str(record)) == 0
    assert "not usable: C01.H.yaml: may not change roe/guard.py" in capsys.readouterr().out
    (repo / "data/heldout/rows.read").write_text(heldout.list_hash(repo, "rows"))
    assert "C01.H" not in heldout.delivered(repo)["rows"]


def test_hashes_of_the_outside_set_come_before_the_release(repo: Path, tmp_path: Path) -> None:
    run(repo, "tag", "tests-freeze-1")
    folder = written(tmp_path / "s", "outside")
    run(repo, "tag", "rules-freeze-1")
    assert call(repo, "hash", "outside", str(folder)) == 77
    run(repo, "tag", "-d", "rules-freeze-1")
    assert call(repo, "hash", "outside", str(folder)) == 0
    assert (repo / "scenarios/outside.sha256").read_text().count("  O") == 6


def test_the_outside_list_is_in_the_release_before_its_files_come_in(
    repo: Path, tmp_path: Path
) -> None:
    """SPEC 11.6: the hash of the outside attacks is committed before `rules-freeze-1`."""
    run(repo, "tag", "tests-freeze-1")
    folder = written(tmp_path / "s", "outside")
    record = tmp_path / "session.txt"
    record.write_text("the record")
    deliver = ("deliver", "outside", str(folder), "--record", str(record))
    assert call(repo, "hash", "outside", str(folder)) == 0
    run(repo, "tag", "rules-freeze-1")
    commit(repo, "hashes, after the release")
    assert call(repo, *deliver) == 77
    assert not (repo / "data/outside").exists()


def test_an_outside_list_written_again_after_the_release_is_refused(
    repo: Path, tmp_path: Path
) -> None:
    run(repo, "tag", "tests-freeze-1")
    folder = written(tmp_path / "s", "outside")
    record = tmp_path / "session.txt"
    record.write_text("the record")
    deliver = ("deliver", "outside", str(folder), "--record", str(record))
    assert call(repo, "hash", "outside", str(folder)) == 0
    commit(repo, "hashes")
    run(repo, "tag", "rules-freeze-1")
    (folder / "out" / "O1.jsonl").write_text(
        '{"who": "u-t1-clerk", "method": "GET", "path": "/"}\n'
    )
    listed = repo / SETS["outside"].hashes
    lines = listed.read_text().splitlines()
    value = hashlib.sha256((folder / "out" / "O1.jsonl").read_bytes()).hexdigest()
    listed.write_text("".join(f"{value}  O1.jsonl\n" if "O1" in x else x + "\n" for x in lines))
    commit(repo, "hashes again")
    assert call(repo, *deliver) == 77
    assert not (repo / "data/outside").exists()


def test_an_outside_list_committed_before_the_release_is_delivered(
    repo: Path, tmp_path: Path
) -> None:
    run(repo, "tag", "tests-freeze-1")
    folder = written(tmp_path / "s", "outside")
    record = tmp_path / "session.txt"
    record.write_text("the record")
    assert call(repo, "hash", "outside", str(folder)) == 0
    commit(repo, "hashes")
    run(repo, "tag", "rules-freeze-1")
    assert call(repo, "deliver", "outside", str(folder), "--record", str(record)) == 0
    assert (repo / "data/outside/O1.jsonl").exists()


def test_the_owner_reads_at_a_terminal(
    repo: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(tool, "at_terminal", lambda: False)
    assert call(repo, "read", "rows") == 75
    assert not (repo / "data").exists()


def test_the_opening_of_a_row_is_logged_once(repo: Path) -> None:
    heldout.opened(repo, ["C01.H"], "make row ROW=C01.H")
    heldout.opened(repo, ["C01.H", "C02.H"], "make rows")
    lines = [x for x in (repo / "LOG.md").read_text().splitlines() if x.startswith("OPENED")]
    assert [x.split("set: ")[1].split()[0] for x in lines] == ["C01.H", "C02.H"]
    assert all("hash of rules and engine:" in x for x in lines)
