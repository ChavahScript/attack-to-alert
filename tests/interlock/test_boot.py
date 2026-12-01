"""T0.09: the boot interlock (SPEC 4.3). Route tables are texts of the test."""

from __future__ import annotations

from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from tests.support import needs

needs("lab/interlock.py")

from lab.interlock import boot_reasons  # noqa: E402

ORDER = (
    "not_labelled",
    "no_lab_key",
    "route_unreadable",
    "route_v4",
    "route_v6",
    "cloud_variable",
    "cloud_file",
)
HEADER4 = (
    "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT"
    "                                                       \n"
)


def line4(destination: str, gateway: str, mask: str, flags: str = "0001", dev: str = "eth0") -> str:
    fields = (dev, destination, gateway, flags, "0", "0", "0", mask, "0", "0", "0")
    return "\t".join(fields) + "  \n"


def line6(prefix: str, length: str, dev: str) -> str:
    zero = "0" * 32
    fields = (prefix, length, zero, "00", zero, "00000100", "00000001", "00000000", "00000001")
    return " ".join(fields) + f"     {dev}\n"


ZERO = "0" * 32
LAB4 = HEADER4 + line4("004D1EAC", "00000000", "00FFFFFF")
DEFAULT4 = line4("00000000", "014D1EAC", "00000000", "0003")
LO6 = line6(ZERO, "00", "lo")
LAB6 = line6("fe80" + "0" * 28, "40", "eth0") + line6("ff00" + "0" * 28, "08", "eth0") + LO6
HALVES = line4("00000000", "014D1EAC", "00000080") + line4("00000080", "014D1EAC", "00000080")
GOOD: dict[str, Any] = {
    "env_names": ["PATH", "HOME"],
    "build": "weak:C01.F1",
    "has_lab_key": True,
    "route4": LAB4,
    "route6": LAB6,
    "files": [],
}
CLOUD_FILES = (
    "/root/.aws/credentials",
    "/home/app/.aws/credentials",
    "/root/.config/gcloud",
    "/root/.azure",
)

LX: dict[str, tuple[dict[str, Any], list[str]]] = {
    "LX01": ({}, []),
    "LX02": ({"route4": LAB4 + DEFAULT4}, ["route_v4"]),
    "LX03": ({"route6": LAB6 + line6(ZERO, "00", "eth0")}, ["route_v6"]),
    "LX04": ({"route6": LAB6 + LO6}, []),
    "LX05": ({"env_names": ["PATH", "AWS_ACCESS_KEY_ID"]}, ["cloud_variable"]),
    "LX06": ({"files": ["/root/.aws/credentials"]}, ["cloud_file"]),
    "LX07": ({"has_lab_key": False}, ["no_lab_key"]),
    "LX08": (
        {"has_lab_key": False, "route4": LAB4 + DEFAULT4, "env_names": ["AWS_PROFILE"]},
        ["no_lab_key", "route_v4", "cloud_variable"],
    ),
    "LX09": ({"route4": ""}, ["route_unreadable"]),
    "LX10": ({"route4": LAB4 + HALVES}, ["route_v4"]),
    "LX11": ({"build": None}, ["not_labelled"]),
    "LX12": ({"build": "main", "route4": LAB4 + DEFAULT4}, ["route_v4"]),
    "LX13": ({"build": "weak:"}, ["not_labelled"]),
    "LX14": ({"route6": None}, []),
    "LX15": ({"route6": LAB6 + line6("2000" + "0" * 28, "03", "eth0")}, ["route_v6"]),
}
MORE: dict[str, tuple[dict[str, Any], list[str]]] = {
    "main": ({"build": "main"}, []),
    "pair": ({"build": "weak:PAIR1"}, []),
    "patch": ({"build": "weak:W14"}, []),
    "build empty": ({"build": ""}, ["not_labelled"]),
    "build in capitals": ({"build": "MAIN"}, ["not_labelled"]),
    "build with a line end": ({"build": "main\n"}, ["not_labelled"]),
    "build with more behind it": ({"build": "mainly"}, ["not_labelled"]),
    "row with more behind it": ({"build": "weak:C01.F1x"}, ["not_labelled"]),
    "row with a line end": ({"build": "weak:C01.F1\n"}, ["not_labelled"]),
    "not a row": ({"build": "weak:hello"}, ["not_labelled"]),
    "row without the word": ({"build": "C01.F1"}, ["not_labelled"]),
    "no IPv4 table": ({"route4": None}, ["route_unreadable"]),
    "IPv4 table without header": (
        {"route4": line4("004D1EAC", "00000000", "00FFFFFF")},
        ["route_unreadable"],
    ),
    "IPv4 line that cannot be split": ({"route4": LAB4 + "eth0\n"}, ["route_v4"]),
    "another private network": (
        {"route4": LAB4 + line4("000011AC", "00000000", "0000FFFF")},
        ["route_v4"],
    ),
    "lab network with a wider mask": (
        {"route4": HEADER4 + line4("00001EAC", "00000000", "0000FFFF")},
        ["route_v4"],
    ),
    "a route to one host": (
        {"route4": LAB4 + line4("09710CB", "014D1EAC", "FFFFFFFF")},
        ["route_v4"],
    ),
    "byte order of another machine": (
        {"route4": HEADER4 + line4("AC1E4D00", "00000000", "FFFFFF00")},
        ["route_v4"],
    ),
    "IPv6 line that cannot be split": ({"route6": LAB6 + "fe80 40\n"}, ["route_v6"]),
    "IPv6 table empty": ({"route6": ""}, []),
    "unique local": ({"route6": LAB6 + line6("fd00" + "0" * 28, "08", "eth0")}, ["route_v6"]),
    "link local, other end": ({"route6": line6("febf" + "0" * 28, "40", "eth0")}, []),
    "just behind link local": (
        {"route6": line6("fec0" + "0" * 28, "40", "eth0")},
        ["route_v6"],
    ),
    "wider than link local": (
        {"route6": line6("fe80" + "0" * 28, "09", "eth0")},
        ["route_v6"],
    ),
    "a device called lo0": ({"route6": line6(ZERO, "00", "lo0")}, ["route_v6"]),
    "azure": ({"env_names": ["AZURE_TENANT_ID"]}, ["cloud_variable"]),
    "google": ({"env_names": ["GOOGLE_APPLICATION_CREDENTIALS"]}, ["cloud_variable"]),
    "gcp": ({"env_names": ["GCP_PROJECT"]}, ["cloud_variable"]),
    "another variable": ({"env_names": ["MY_AWS_X", "AWSX"]}, []),
    "another file": ({"files": ["/etc/passwd"]}, []),
    "everything": (
        {
            "env_names": ["GCP_X"],
            "build": "x",
            "has_lab_key": False,
            "route4": LAB4 + DEFAULT4,
            "route6": line6(ZERO, "00", "eth0"),
            "files": ["/root/.azure"],
        },
        [code for code in ORDER if code != "route_unreadable"],
    ),
    "everything, no IPv4 table": (
        {
            "env_names": ["GCP_X"],
            "build": None,
            "has_lab_key": False,
            "route4": None,
            "route6": "broken\n",
            "files": ["/root/.azure"],
        },
        [code for code in ORDER if code != "route_v4"],
    ),
}


def test_t0_09_table_is_complete() -> None:
    assert list(LX) == [f"LX{n:02d}" for n in range(1, 16)]


@pytest.mark.parametrize("row", LX)
def test_t0_09_examples(row: str) -> None:
    changes, expected = LX[row]
    assert boot_reasons(**{**GOOD, **changes}) == expected


@pytest.mark.parametrize("row", MORE)
def test_t0_09_words_of_the_table(row: str) -> None:
    changes, expected = MORE[row]
    assert boot_reasons(**{**GOOD, **changes}) == expected


@pytest.mark.parametrize("path", CLOUD_FILES)
def test_t0_09_cloud_files(path: str) -> None:
    assert boot_reasons(**{**GOOD, "files": ["/etc/hosts", path]}) == ["cloud_file"]


texts = st.one_of(st.none(), st.text(max_size=80))


@settings(max_examples=1000)
@given(
    st.lists(st.text(max_size=10), max_size=3),
    texts,
    st.booleans(),
    st.one_of(texts, st.text(max_size=80).map(lambda t: LAB4 + t)),
    st.one_of(texts, st.text(max_size=80).map(lambda t: LAB6 + t)),
    st.lists(st.sampled_from(CLOUD_FILES), max_size=2),
)
def test_t0_09_codes_in_order_and_never_an_exception(
    env: list[str],
    build: str | None,
    key: bool,
    four: str | None,
    six: str | None,
    files: list[str],
) -> None:
    codes = boot_reasons(env, build, key, four, six, files)
    assert codes == [code for code in ORDER if code in codes]
    if not key:
        assert "no_lab_key" in codes
    if files:
        assert "cloud_file" in codes
