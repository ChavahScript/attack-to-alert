"""T5.07: nothing in a tracked file that should not be there. The history is the job `secrets`."""

from __future__ import annotations

import re
import subprocess
from pathlib import Path

import pytest

from assurance import scan

ROOT = Path(__file__).resolve().parents[2]
# The last part of a UUID has 12 characters too.
ACCOUNT = re.compile(r"(?<![0-9A-Za-z.])(?<![0-9a-f]{4}-)\d{12}(?![0-9A-Za-z.])")
KEY_ID = re.compile(r"(?<![A-Z0-9])(?:AKIA|ASIA|AROA|AIDA|ANPA|AGPA)[A-Z0-9]{16}(?![A-Z0-9])")
MAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}")
RESERVED = re.compile(
    r"@(?:[\w.-]+\.)?(?:example\.(?:com|net|org)|[\w-]+\.(?:example|test|invalid))$"
)
# The co-author line that every commit ends with, and the sentence of TESTING 7 about the history.
AT = "@"  # put together, so that this file holds no address
EXCEPTIONS = {
    ("CLAUDE.md", f"noreply{AT}anthropic.com"),
    ("docs/TESTING.md", f"noreply{AT}github.com"),
}


def faults(name: str, text: str) -> list[str]:
    found = [f"{name}: a number of 12 digits" for _ in ACCOUNT.findall(text)]
    found += [f"{name}: a key id" for _ in KEY_ID.findall(text)]
    for address in MAIL.findall(text):
        if not RESERVED.search(address) and (name, address) not in EXCEPTIONS:
            found.append(f"{name}: an address, {address}")
    return found


def tracked() -> list[str]:
    done = subprocess.run(
        ["git", "-C", str(ROOT), "ls-files", "-z"], check=True, capture_output=True
    )
    return [n for n in done.stdout.decode().split("\0") if n]


def test_t5_07_tracked_files():
    found, names = [], tracked()
    for name in names:
        path = ROOT / name
        if path.is_file():
            found += faults(name, path.read_text(encoding="utf-8", errors="replace"))
    assert len(names) > 50
    assert found == []


def test_t5_07_no_tracked_file_is_ignored():
    done = subprocess.run(
        ["git", "-C", str(ROOT), "ls-files", "-z", "--cached", "--ignored", "--exclude-standard"],
        check=True,
        capture_output=True,
    )
    assert done.stdout == b""


TWELVE = "1" * 12


@pytest.mark.parametrize(
    "text",
    [
        f"account {TWELVE}",
        f"arn:aws:iam::{TWELVE}:role/x",
        "AKIA" + "Q" * 16,
        f"mail somebody{AT}mail.org",
        f"mail noreply{AT}anthropic.com",
    ],
)
def test_t5_07_each_fault_is_found(text: str):
    assert len(faults("docs/x.md", text)) == 1


@pytest.mark.parametrize(
    "text",
    [
        "1806278400000",  # 13 digits: milliseconds
        "1806278400",
        "a" + TWELVE,  # inside a hash
        "6f1c0e1e-3c1b-4f0a-9d2e-" + TWELVE,
        f"somebody{AT}example.com",
        f"bill{AT}vendor.example",
        "actions/checkout" + AT + "3d3c42e5aac5ba805825da76410c181273ba90b1",
    ],
)
def test_t5_07_what_is_allowed(text: str):
    assert faults("docs/x.md", text) == []


def test_t5_07_addresses_of_the_history(tmp_path: Path):
    """The rule itself, on a repository made here; the real history is read in the job `secrets`."""

    def commit(address: str) -> None:
        subprocess.run(
            ["git", "-C", str(tmp_path), "-c", "user.name=x", "-c", f"user.email={address}",
             "commit", "-q", "--allow-empty", "-m", "x"],
            check=True,
            capture_output=True,
        )  # fmt: skip

    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    hidden = AT + "users.noreply.github.com"
    commit(f"1+someone{hidden}")
    commit("noreply" + AT + "github.com")
    assert scan.addresses(tmp_path) == []
    commit("someone" + AT + "mail.org")
    commit("someone" + hidden + ".evil.org")
    assert len(scan.addresses(tmp_path)) == 2
