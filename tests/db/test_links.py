"""T1.17: the file link vector (SPEC 6.7)."""

from __future__ import annotations

import pytest

from tests.support import needs

needs("payables/files.py")

from payables.files import link_mac, link_valid  # noqa: E402

KEYS = {"k1": bytes(range(32)), "k2": bytes(32)}
EXP = 1806278700
MAC = "8fa096010f421238e042a869ce33e8259058c26bd18c90884c0622bb3909aae2"
GOOD = {
    "kid": "k1",
    "tenant": "t1",
    "user": "u-t1-clerk",
    "file": "f-0001",
    "exp": str(EXP),
    "mac": MAC,
}


def valid(now: int = EXP - 300, **changes: str) -> bool:
    return link_valid(KEYS, now, **{**GOOD, **changes})


def test_t1_17_vector() -> None:
    assert link_mac(KEYS["k1"], "k1", "t1", "u-t1-clerk", "f-0001", EXP) == MAC
    assert valid()


@pytest.mark.parametrize(
    ("now", "good"), [(EXP - 301, False), (EXP - 300, True), (EXP - 1, True), (EXP, False)]
)
def test_t1_17_time(now: int, good: bool) -> None:
    assert valid(now) is good


@pytest.mark.parametrize(
    "changes",
    [
        {"tenant": "t2"},
        {"user": "u-t1-approver"},
        {"file": "f-0002"},
        {"exp": str(EXP - 1)},
        {"exp": str(EXP + 1)},
        {"kid": "k2"},
        {"kid": "k3"},
        {"kid": ""},
        {"mac": ""},
        {"mac": MAC[:-1]},
        {"mac": MAC + "0"},
        {"mac": MAC.upper()},
        {"mac": "0" * 64},
        {"exp": f"0{EXP}"},
        {"exp": f"{EXP} "},
        {"exp": f"+{EXP}"},
        {"exp": f"{EXP}.0"},
        {"exp": ""},
        {"exp": "-1"},
        {"exp": "9" * 5000},
        # The fields moved over a separator: the same text under another reading.
        {"tenant": "t1|u-t1-clerk", "user": "f-0001", "file": str(EXP)},
        {"user": "u-t1-clerk|f-0001", "file": ""},
        {"file": "٠"},
    ],
)
def test_t1_17_every_other_link_is_refused(changes: dict[str, str]) -> None:
    for now in (EXP - 300, EXP - 100):
        assert valid(now, **changes) is False


def test_t1_17_a_link_of_301_seconds_is_refused_with_a_right_mac() -> None:
    mac = link_mac(KEYS["k1"], "k1", "t1", "u-t1-clerk", "f-0001", EXP + 1)
    assert valid(EXP - 300, exp=str(EXP + 1), mac=mac) is False
    assert valid(EXP - 299, exp=str(EXP + 1), mac=mac) is True
