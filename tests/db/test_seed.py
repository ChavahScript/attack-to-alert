"""T1.11: the seeded data (SPEC 5.9)."""

from __future__ import annotations

import re
import subprocess
import sys
import uuid
from collections import Counter
from pathlib import Path

import pytest

from tests.support import ROOT, TestDatabase, needs

needs("payables/seed.py")

CANARY = re.compile(r"CANARY-(t[123])-[0-9a-f]{8}(?![0-9a-f])")


def write(folder: Path, seed: int) -> tuple[bytes, bytes]:
    folder.mkdir()
    subprocess.run(
        [
            *(sys.executable, "-m", "payables.seed", "--seed", str(seed)),
            *("--sql", str(folder / "seed.sql"), "--canaries", str(folder / "canaries.txt")),
        ],
        cwd=ROOT,
        check=True,
        capture_output=True,
    )
    return (folder / "seed.sql").read_bytes(), (folder / "canaries.txt").read_bytes()


def test_t1_11_same_seed_same_bytes(tmp_path: Path) -> None:
    one, two = write(tmp_path / "a", 1), write(tmp_path / "b", 1)
    assert one == two
    assert write(tmp_path / "c", 2) != one


def test_t1_11_canary_list(tmp_path: Path) -> None:
    lines = write(tmp_path / "a", 1)[1].decode().splitlines()
    assert len(lines) == len(set(lines)) == 600 + 600 + 30
    assert all(CANARY.fullmatch(line) for line in lines)
    assert Counter(line.split("-")[1] for line in lines) == {"t1": 410, "t2": 410, "t3": 410}


@pytest.mark.db
def test_t1_11_counts(database: TestDatabase) -> None:
    def count(table: str) -> dict[str, int]:
        rows = database.rows(f"SELECT tenant, count(*) AS n FROM {table} GROUP BY tenant")
        return {r["tenant"]: r["n"] for r in rows}

    assert count("vendor") == {"t1": 10, "t2": 10, "t3": 10}
    assert count("invoice") == {"t1": 200, "t2": 200, "t3": 200}
    assert count("attachment") == {"t1": 200, "t2": 200, "t3": 200}
    assert count("app_user") == {"t1": 5, "t2": 4, "t3": 4}
    states = database.rows(
        "SELECT tenant, state, count(*) AS n FROM invoice GROUP BY tenant, state"
    )
    for tenant in ("t1", "t2", "t3"):
        found = {r["state"]: r["n"] for r in states if r["tenant"] == tenant}
        assert found == {"draft": 100, "submitted": 80, "approved": 20}


@pytest.mark.db
def test_t1_11_people(database: TestDatabase) -> None:
    rows = database.rows("SELECT * FROM app_user")
    expected = {
        f"u-{t}-{r}": (t, {r})
        for t in ("t1", "t2", "t3")
        for r in ("clerk", "approver", "admin", "auditor")
    }
    expected["u-t1-dual"] = ("t1", {"clerk", "approver"})
    assert {r["id"]: (r["tenant"], set(r["roles"])) for r in rows} == expected
    assert len(rows) == 13
    assert all(r["disabled"] is False and r["sessions_valid_after"] == 0 for r in rows)


@pytest.mark.db
def test_t1_11_every_text_holds_a_canary_of_its_tenant(
    database: TestDatabase, tmp_path: Path
) -> None:
    listed = set(write(tmp_path / "a", 1)[1].decode().splitlines())
    seen: list[str] = []
    for table, column in (
        ("invoice", "memo"),
        ("attachment", "text"),
        ("vendor", "account_token"),
    ):
        for row in database.rows(f"SELECT tenant, {column} AS text FROM {table}"):
            found = [m[0] for m in CANARY.finditer(row["text"])]
            assert found, (table, row)
            assert all(c.split("-")[1] == row["tenant"] for c in found)
            seen += found
    assert set(seen) == listed


@pytest.mark.db
def test_t1_11_ids_and_first_toucher(database: TestDatabase) -> None:
    for table in ("vendor", "invoice", "attachment"):
        for row in database.rows(f"SELECT id FROM {table}"):
            parsed = uuid.UUID(row["id"])
            assert (parsed.version, str(parsed)) == (4, row["id"])
    for row in database.rows("SELECT * FROM invoice"):
        assert row["touched_by"], "who created it"
        assert row["approved_by"] not in row["touched_by"]
        assert (row["approved_by"] is not None) == (row["state"] == "approved")
