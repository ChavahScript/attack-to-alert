"""T3.18: the kill matrix itself, and the file it wrote."""

from __future__ import annotations

import csv
import os
import socket
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

import pytest

from tests.support import ROOT, needs

needs("tools/kill_matrix.py", "weak/meta.yaml")

from tools import kill_matrix as km  # noqa: E402

RESULTS = ROOT / "results" / "kill-matrix.csv"


def run(patch: str, **results: str) -> Any:
    return km.Run(patch, {f"f.py::test_{k}": v for k, v in results.items()})


PATCHES = [km.Patch("W01", Path("x"), ("T3.01",)), km.Patch("W02", Path("y"), ("T3.02",))]
BASE = {"t3_01_a": "survived", "t3_02_b": "survived", "plain": "survived"}


def verdict(**changes: Any) -> list[str]:
    runs = {
        "none": run("none", **BASE),
        "W01": run("W01", **(BASE | {"t3_01_a": "died"})),
        "W02": run("W02", **(BASE | {"t3_02_b": "died"})),
    }
    return km.verdict(PATCHES, runs | changes)


def test_every_patch_killed_by_its_own_test_is_no_fault() -> None:
    assert verdict() == []


@pytest.mark.parametrize(
    "changes, fault",
    [
        ({"W01": run("W01", **BASE)}, "W01: T3.01 does not die"),
        ({"W01": run("W01", **(BASE | {"plain": "died"}))}, "W01: T3.01 does not die"),
        ({"W01": run("W01", **(BASE | {"t3_01_a": "skipped"}))}, "W01: T3.01 does not die"),
        ({"W01": run("W01", **(BASE | {"t3_01_a": "error"}))}, "W01: f.py::test_t3_01_a error"),
        ({"none": run("none", **(BASE | {"plain": "died"}))}, "main: f.py::test_plain died"),
        (
            {"none": run("none", plain="survived", t3_02_b="survived")},
            "W01: T3.01 does not exist or does not pass on main",
        ),
        (
            {"none": run("none", **(BASE | {"t3_01_a": "skipped"}))},
            "W01: T3.01 does not exist or does not pass on main",
        ),
        (
            {"W02": km.Run("W02", problem="the patch does not apply")},
            "W02: the patch does not apply",
        ),
    ],
)
def test_anything_else_is_a_fault(changes: dict[str, Any], fault: str) -> None:
    assert fault in verdict(**changes)


@pytest.mark.parametrize(
    "name, number",
    [
        ("tests/a.py::test_t3_01_reads", "T3.01"),
        ("tests/a.py::test_T6_14_old", "T6.14"),
        ("tests/a.py::TestT3.01", "T3.01"),
        ("tests/test_t3_02.py::test_plain", ""),
    ],
)
def test_a_test_is_known_by_the_number_in_its_own_name(name: str, number: str) -> None:
    assert km.test_id(name) == number


def test_the_worst_parameter_decides() -> None:
    case = '<testcase file="f.py" name="test_a[{}]">{}</testcase>'
    text = "".join(
        case.format(n, inner) for n, inner in enumerate(("", "<failure/>", "", "<skipped/>"))
    )
    assert km.read_report(f"<testsuites>{text}</testsuites>") == {"f.py::test_a": "died"}
    text += case.format("x", "<error/>")
    assert km.read_report(f"<testsuites>{text}</testsuites>") == {"f.py::test_a": "error"}


def test_what_is_left_behind_is_told() -> None:
    before = {"databases": {"a"}, "roles": [("x", False)], "invoice": (600, "h")}
    assert km.left_behind(before, {**before, "databases": {"a"}}) == []
    after = {"databases": {"a", "a2a_test_1"}, "roles": [("x", True)], "invoice": (600, "h")}
    found = km.left_behind(before, after)
    assert "a2a_test_1" in found[0]
    assert found[1:] == ["changed by the run: roles"]


def test_a_patch_without_a_killer_is_no_entry(tmp_path: Path) -> None:
    meta = tmp_path / "meta.yaml"
    meta.write_text("patches: {W01: {killers: [], set: own}}")
    with pytest.raises(ValueError):
        km.load_patches(meta, tmp_path)


@pytest.mark.parametrize("what", ["bind", "connect", "lookup", "listen"])
def test_no_python_socket_works_beside_the_plugin(what: str, tmp_path: Path) -> None:
    """The plugin alone is tried here, on a file that only asks for a socket."""
    calls = {
        "bind": "socket.socket().bind(('127.0.0.1', 0))",
        "connect": "socket.socket().connect(('127.0.0.1', 9))",
        "lookup": "socket.getaddrinfo('localhost', 80)",
        "listen": "socket.socket().listen()",
    }
    file = tmp_path / "test_x.py"
    file.write_text(f"import socket\ndef test_x():\n    {calls[what]}\n")
    done = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-p", "tools.no_listen", "-p", "no:cacheprovider",
         "--rootdir", str(tmp_path), str(file)],
        cwd=ROOT, capture_output=True, text=True, check=False,
    )  # fmt: skip
    assert done.returncode == 1
    assert "ListenRefused" in done.stdout


def test_arguments(capsys: pytest.CaptureFixture[str]) -> None:
    assert km.main(["--only", "W99"]) == 2
    assert "W99" in capsys.readouterr().err


def listening() -> bool:
    """Whether anything answers on the port of the API on this machine."""
    with socket.socket() as probe:
        probe.settimeout(0.5)
        return probe.connect_ex(("127.0.0.1", 8000)) == 0


@pytest.mark.db
@pytest.mark.slow
def test_t3_18_two_patches_and_nothing_left(
    cluster: tuple[str, dict[str, str]], tmp_path: Path
) -> None:
    """One patch of a route and the one of a migration. The whole matrix: `make kill-matrix`."""
    out = tmp_path / "matrix.csv"
    before, copies, listened = km.fingerprint(cluster[0]), km.copies(), listening()
    done = subprocess.run(
        [sys.executable, "-m", "tools.kill_matrix", "--only", "W05,W10", "--out", str(out)],
        cwd=ROOT, capture_output=True, text=True, env=dict(os.environ), check=False,
    )  # fmt: skip
    assert done.returncode == 0, done.stderr
    assert "2 of 2 patches killed" in done.stdout
    with out.open(encoding="utf-8", newline="") as file:
        lines = list(csv.DictReader(file))
    killed = {
        (x["patch"], x["test"].rpartition("::")[2][:10]) for x in lines if x["named"] == "yes"
    }
    assert killed == {("W05", "test_t3_05"), ("W10", "test_t3_10")}
    assert all(x["result"] == "survived" for x in lines if x["patch"] == "none")
    after = km.fingerprint(cluster[0])
    assert {k: v for k, v in after.items() if k != "databases"} == {
        k: v for k, v in before.items() if k != "databases"
    }
    assert km.copies() == copies
    assert listening() == listened


@pytest.mark.skipif(not RESULTS.exists(), reason="not run yet: results/kill-matrix.csv")
def test_t3_18_the_committed_matrix_has_no_empty_killer() -> None:
    with RESULTS.open(encoding="utf-8", newline="") as file:
        lines = list(csv.DictReader(file))
    assert tuple(lines[0]) == km.COLUMNS
    killed = {x["patch"] for x in lines if x["named"] == "yes" and x["result"] == "died"}
    assert killed == {p.id for p in km.load_patches()}
    assert {x["result"] for x in lines if x["patch"] == "none"} == {"survived"}


def test_the_passwords_of_the_development_database_are_linked_and_never_copied(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    real = tmp_path / "secrets"
    real.mkdir()
    (real / "x.password").write_text("generated")
    monkeypatch.setattr(km, "DEV_SECRETS", real)
    monkeypatch.delenv("A2A_ADMIN_DSN", raising=False)
    monkeypatch.setenv("AWS_PROFILE", "x")
    with tempfile.TemporaryDirectory(dir=tmp_path) as folder:
        env = km.environment(Path(folder))
        link = Path(folder) / "lab" / "run" / "dev" / "secrets"
        assert link.is_symlink()
        assert (link / "x.password").read_text() == "generated"
        assert "AWS_PROFILE" not in env
    # Deleting the copy deletes the link and not what it points to.
    assert (real / "x.password").exists()


def test_held_out_faults_are_killed_by_any_test_and_need_a_delivery(capsys: Any) -> None:
    from tools import kill_matrix as module

    patches = [module.Patch(f"C0{n}.H", Path("x"), ()) for n in (1, 2)]
    runs = {
        "C01.H": module.Run("C01.H", {"t::test_a": module.SURVIVED, "t::test_b": module.DIED}),
        "C02.H": module.Run("C02.H", {"t::test_a": module.SURVIVED, "t::test_b": module.SKIPPED}),
    }
    assert module.noticed(patches, runs).startswith("1 of 2 held-out code faults killed")
    if module.heldout_patches() == []:
        assert module.main(["--heldout"]) == 65
        assert "nothing was delivered" in capsys.readouterr().err
