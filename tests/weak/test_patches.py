"""T3.16, and the form of `weak/meta.yaml` (SPEC 8.1, 8.2; CONTROLS 3)."""

from __future__ import annotations

import re
import subprocess
from pathlib import Path
from typing import Any

import pytest
import yaml

from tests.support import ROOT, needs

needs("weak/meta.yaml")

META: dict[str, Any] = yaml.safe_load((ROOT / "weak" / "meta.yaml").read_text(encoding="utf-8"))
PATCHES, DRIFTS, ROWS = META["patches"], META["drifts"], META["rows"]
FILES = sorted((ROOT / "weak").glob("*.patch"))

# SPEC 8.2: CWE, OWASP, killer.
LISTED = {
    "W01": (862, "API1:2023", "T3.01"),
    "W02": (863, "API5:2023", "T3.02"),
    "W03": (653, "API1:2023", "T3.03"),
    "W04": (841, "API6:2023", "T3.04"),
    "W05": (915, "API3:2023", "T3.05"),
    "W06": (287, "API2:2023", "T3.06"),
    "W07": (1464, "API2:2023", "T3.07"),
    "W08": (778, "A09:2025", "T3.08"),
    "W09": (532, "A09:2025", "T3.09"),
    "W10": (266, "A09:2025", "T3.10"),
    "W11": (223, "A09:2025", "T3.11"),
    "W12": (1464, "none", "T3.12"),
    "W13": (862, "none", "T3.13"),
    "W14": (89, "A05:2025", "T3.14"),
    "W15": (345, "API2:2023", "T3.15"),
    "EB1": (354, "none", "T6.16"),
    "EB2": ("none", "none", "T6.14"),
    "EB3": ("none", "none", "T6.15"),
}
# CONTROLS 3: row -> off-ways, attack, kinds that must turn red.
TABLE = {
    "C01.F1": ("W01", "S01a", {"static", "behaviour"}),
    "C01.F2": ("W02", "S03", {"static", "behaviour"}),
    "C02.F2": ("W03", "S01b", {"live", "behaviour"}),
    "C02.F3": ("DR1", "S01a", {"live"}),
    "C03.F1": ("W05", "S02b", {"behaviour"}),
    "C03.F2": ("W04", "S02a", {"behaviour"}),
    "C04.F1": ("W07", "S04b", {"behaviour"}),
    "C04.F2": ("W06", "S04a", {"behaviour"}),
    "C05.F1": ("W09", "S05", {"behaviour"}),
    "C05.F2": ("W08", "S01a", {"behaviour"}),
    "C06.F2": ("W10", "S06a", {"live"}),
    "C06.F5": ("EB1", "S06b", {"live"}),
    "C07.F2": ("W11", "S01a", {"live"}),
    "C07.F3": ("DR2", "S01a", {"live"}),
    "C08.F1": ("W09 W13", "S05", {"behaviour"}),
    "C08.F2": ("W09 W12", "S05", {"behaviour"}),
    "C09.F4": ("EB3", "none", {"inventory"}),
    "C09.F5": ("EB2", "none", {"static"}),
    "PAIR1": ("W01 DR1", "S01a", {"static", "behaviour", "live"}),
}
# DETECTION 4.
RULES: dict[str, Any] = {
    "C01.F1": ["R04"], "C01.F2": ["R05", "R06"], "C02.F2": ["R02"], "C02.F3": ["R01"],
    "C03.F1": ["R03"], "C03.F2": ["R03"], "C04.F1": ["R12"], "C04.F2": ["R07"],
    "C05.F1": ["R08"], "C05.F2": [], "C06.F2": ["R09"], "C06.F5": [], "C07.F2": [],
    "C07.F3": ["R10"], "C08.F1": ["R08"], "C08.F2": ["R08", "R11"], "PAIR1": ["R04"],
    "C09.F4": "n/a", "C09.F5": "n/a",
}  # fmt: skip


def changed(path: Path) -> list[str]:
    lines = path.read_text(encoding="utf-8").splitlines()
    return [x for x in lines if x[:1] in "+-" and not x.startswith(("+++ ", "--- "))]


def test_t3_16_there_is_a_file_for_each_entry_and_an_entry_for_each_file() -> None:
    assert [p.stem for p in FILES] == sorted(PATCHES)
    assert len(FILES) == 18


@pytest.mark.parametrize("path", FILES, ids=lambda p: p.stem)
def test_t3_16_applies_to_main(path: Path) -> None:
    done = subprocess.run(
        ["git", "-C", str(ROOT), "apply", "--check", str(path)], capture_output=True, check=False
    )
    assert done.returncode == 0, done.stderr.decode()


@pytest.mark.parametrize("path", FILES, ids=lambda p: p.stem)
def test_t3_16_changes_at_most_six_lines_of_the_files_it_names(path: Path) -> None:
    assert 1 <= len(changed(path)) <= 6
    text = path.read_text(encoding="utf-8")
    names = re.findall(r"^\+\+\+ b/(.+)$", text, re.MULTILINE)
    assert names == re.findall(r"^--- a/(.+)$", text, re.MULTILINE) == PATCHES[path.stem]["files"]


@pytest.mark.parametrize("path", FILES, ids=lambda p: p.stem)
def test_a_patch_talks_to_nothing_outside_and_holds_no_attack(path: Path) -> None:
    added = "\n".join(x[1:] for x in changed(path) if x.startswith("+"))
    outside = r"https?:|socket|urllib|httpx|requests|subprocess|os\.system|eval\(|exec\(|import "
    assert not re.search(outside, added)
    assert not re.search(
        r"^(new|deleted) file|^rename |^GIT binary", path.read_text(), re.MULTILINE
    )


@pytest.mark.parametrize("name", LISTED)
def test_each_entry_has_what_the_specification_lists(name: str) -> None:
    entry = PATCHES[name]
    assert {
        "row", "class", "cwe", "owasp", "files", "killers", "scenario", "names", "set", "undo",
    } <= set(entry)  # fmt: skip
    assert (entry["cwe"], entry["owasp"], *entry["killers"]) == LISTED[name]
    assert entry["set"] == "own"


def test_the_rows_are_the_18_own_rows_and_the_pair() -> None:
    assert list(ROWS) == list(TABLE)
    for row, (off, attack, red) in TABLE.items():
        entry = ROWS[row]
        drift = [] if entry["drift"] == "none" else [entry["drift"]]
        assert [*entry["build"], *drift] == off.split(), row
        assert entry["scenario"] == attack
        assert set(entry["expect"]["evidence"]) == red
        assert entry["expect"]["alert"] == RULES[row]
        assert all(entry["expect"][k] for k in ("attack", "first", "contain"))
        for part in off.split():
            assert row in (PATCHES | DRIFTS)[part]["row"]


def test_a_patch_without_a_row_is_one_of_the_two_for_the_scanners() -> None:
    assert [n for n, e in PATCHES.items() if not e["row"]] == ["W14", "W15"]
    used = {p for e in ROWS.values() for p in e["build"]}
    assert used == set(PATCHES) - {"W14", "W15"}


@pytest.mark.parametrize("row", [r for r, e in ROWS.items() if len(e["build"]) > 1])
def test_the_patches_of_one_build_apply_together(row: str, tmp_path: Path) -> None:
    files = {f for p in ROWS[row]["build"] for f in PATCHES[p]["files"]}
    for name in files:
        target = tmp_path / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes((ROOT / name).read_bytes())
    for patch in ROWS[row]["build"]:
        subprocess.run(
            ["git", "apply", str(ROOT / "weak" / f"{patch}.patch")], cwd=tmp_path, check=True,
            env={"GIT_CEILING_DIRECTORIES": str(tmp_path.parent), "PATH": "/usr/bin:/bin"},
        )  # fmt: skip


def test_each_drift_has_its_undo() -> None:
    assert set(DRIFTS) == {"DR1", "DR2"}
    one, two = DRIFTS["DR1"], DRIFTS["DR2"]
    assert (one["do"][-1], one["undo"][-1]) == (
        "ALTER ROLE payables_app BYPASSRLS",
        "ALTER ROLE payables_app NOBYPASSRLS",
    )
    assert one["do"][:-1] == one["undo"][:-1]
    assert (two["service"], two["do"], two["undo"]) == ("collector", "stop", "start")
    assert two["names"] == ["api", "idp", "respond", "collector"]


def test_the_table_agrees_with_the_failure_modes() -> None:
    path = ROOT / "gov" / "failure_modes.yaml"
    if not path.exists():
        pytest.skip("not built yet: gov/failure_modes.yaml")
    modes = yaml.safe_load(path.read_text(encoding="utf-8"))
    own = {m["id"]: m for m in modes["rows"] if m["set"] == "own"}
    assert set(own) == set(ROWS) - {"PAIR1"}
    for row, mode in own.items():
        off, attack, red = TABLE[row]
        # YAML 1.1 reads a bare `off` as false.
        ways = mode.get("off", mode.get(False))
        assert (" ".join(ways), mode["attack"] or "none", set(mode["red"])) == (
            off, attack, red,
        )  # fmt: skip
        assert (mode["control"], mode["class"]) == (ROWS[row]["control"], ROWS[row]["class"])
