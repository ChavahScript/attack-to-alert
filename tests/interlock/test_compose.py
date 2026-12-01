"""T0.10: the compose lint (SPEC 4.4): the real file with both profiles and 13 bad fixtures.

Each fixture is the output of `docker compose config --format json` for one bad file, in the form
`{"profile": ..., "config": ...}`. `good_lab.json` and `good_dev.json` differ from the bad ones in
the one planted thing and must give nothing.
"""

from __future__ import annotations

import copy
import json
import os
import shutil
import subprocess
from collections.abc import Callable
from typing import Any

import pytest

from tests.support import ROOT, needs

needs("lab/interlock.py", "lab/compose.yaml")

from lab.interlock import lint_compose  # noqa: E402

BAD = ROOT / "tests" / "interlock" / "bad"
LAB_CODES = tuple(f"CL{n:02d}" for n in range(1, 13))
Config = dict[str, Any]
SUBNET = "172.30.77.0/24"
MODE = "com.docker.network.bridge.gateway_mode_ipv"


def fixture(name: str) -> tuple[Config, str]:
    data = json.loads((BAD / f"{name}.json").read_text())
    return data["config"], data["profile"]


def test_t0_10_one_fixture_for_each_code() -> None:
    codes = sorted(path.stem for path in BAD.glob("CL*.json"))
    assert codes == [f"CL{n:02d}" for n in range(1, 14)]


@pytest.mark.parametrize("name", [*LAB_CODES, "CL13"])
def test_t0_10_bad_fixture(name: str) -> None:
    assert lint_compose(*fixture(name)) == [name]


@pytest.mark.parametrize("name", ["good_lab", "good_dev"])
def test_t0_10_good_fixture(name: str) -> None:
    assert lint_compose(*fixture(name)) == []


@pytest.mark.parametrize(("profile", "project"), [("lab", "a2a"), ("dev", "a2a-dev")])
def test_t0_10_real_file(profile: str, project: str) -> None:
    if shutil.which("docker") is None:
        pytest.skip("the docker command line is not installed")
    done = subprocess.run(
        [
            *("docker", "compose", "-f", "lab/compose.yaml", "-p", project),
            *("--profile", profile, "config", "--format", "json"),
        ],
        cwd=ROOT,
        env={k: v for k, v in os.environ.items() if not k.startswith("A2A_")},
        capture_output=True,
        text=True,
        check=True,
    )
    config = json.loads(done.stdout)
    assert len(config["services"]) == (10 if profile == "lab" else 3)
    assert lint_compose(config, profile) == []


# One change each, on the good fixtures. ------------------------------------------------------


def service(**values: Any) -> Callable[[Config], None]:
    return lambda config: config["services"]["api"].update(values)


def network(**values: Any) -> Callable[[Config], None]:
    return lambda config: config["networks"]["lab"].update(values)


def without(key: str) -> Callable[[Config], None]:
    def change(config: Config) -> None:
        del config["services"]["api"][key]

    return change


def mount(source: str, kind: str = "bind") -> Callable[[Config], None]:
    return lambda config: config["services"]["api"]["volumes"].append(
        {"type": kind, "source": source, "target": "/mnt", "read_only": True}
    )


def port(**values: Any) -> dict[str, Any]:
    return {"mode": "ingress", "target": 8000, "published": "8000", "protocol": "tcp", **values}


def on(**networks: Any) -> Callable[[Config], None]:
    return service(networks=networks)


LAB: list[tuple[str, str, Callable[[Config], None]]] = [
    ("published on localhost", "CL01", service(ports=[port(host_ip="127.0.0.1")])),
    ("host network", "CL02", service(networks={}, network_mode="host")),
    ("network of another container", "CL02", service(networks={}, network_mode="service:db")),
    ("two networks", "CL03", on(lab={"ipv4_address": "172.30.77.10"}, default=None)),
    ("no fixed address", "CL03", on(lab=None)),
    ("address empty", "CL03", on(lab={"ipv4_address": ""})),
    ("first host", "CL03", on(lab={"ipv4_address": "172.30.77.1"})),
    ("address outside the lab", "CL03", on(lab={"ipv4_address": "172.30.78.10"})),
    ("address of another service", "CL03", on(lab={"ipv4_address": "172.30.77.12"})),
    ("no network", "CL03", on()),
    ("internal false", "CL04", network(internal=False)),
    ("internal missing", "CL04", lambda config: config["networks"]["lab"].pop("internal")),
    (
        "gateway mode of IPv6 missing",
        "CL05",
        lambda config: config["networks"]["lab"]["driver_opts"].pop(f"{MODE}6"),
    ),
    (
        "gateway mode nat",
        "CL05",
        network(driver_opts={f"{MODE}4": "nat", f"{MODE}6": "isolated"}),
    ),
    ("no options", "CL05", network(driver_opts={})),
    ("another subnet", "CL05", network(ipam={"config": [{"subnet": "172.30.78.0/24"}]})),
    ("no subnet", "CL05", network(ipam={})),
    ("the socket in another place", "CL06", mount("/run/docker.sock")),
    ("privileged", "CL07", service(privileged=True)),
    ("process names of the host", "CL07", service(pid="host")),
    ("memory of the host", "CL07", service(ipc="host")),
    ("a device", "CL07", service(devices=[{"source": "/dev/null", "target": "/dev/null"}])),
    ("a capability added", "CL08", service(cap_add=["NET_ADMIN"])),
    ("capabilities kept", "CL08", without("cap_drop")),
    ("some capabilities kept", "CL08", service(cap_drop=["NET_RAW"])),
    ("writable", "CL09", without("read_only")),
    ("restart always", "CL10", service(restart="always")),
    ("restart on failure", "CL10", service(restart="on-failure")),
    ("a name of the host", "CL11", service(extra_hosts=["x=192.0.2.1"])),
    ("host.docker.internal", "CL11", service(environment={"X": "http://host.docker.internal:1"})),
    (
        "host.docker.internal in a command",
        "CL11",
        service(command=["nc", "host.docker.internal", "1"]),
    ),
    ("azure variable", "CL12", service(environment={"AZURE_X": "1"})),
    ("gcp variable", "CL12", service(environment={"GCP_X": None})),
    ("the whole disk", "CL12", mount("/")),
    ("a home folder", "CL12", mount("/home/somebody")),
    ("a home folder of macOS", "CL12", mount("/Users/somebody")),
    ("all home folders", "CL12", mount("/Users")),
    ("home of root", "CL12", mount("/root")),
    ("cloud folder", "CL12", mount("/srv/x/.aws")),
    ("keys", "CL12", mount("/home/somebody/.ssh/known_hosts")),
    ("configuration", "CL12", mount("/home/somebody/.config")),
    ("gcloud", "CL12", mount("/srv/gcloud")),
    ("docker settings", "CL12", mount("/home/somebody/.docker")),
]


@pytest.mark.parametrize(("name", "code", "change"), LAB, ids=[row[0] for row in LAB])
def test_t0_10_lab_rules(name: str, code: str, change: Callable[[Config], None]) -> None:
    config, profile = fixture("good_lab")
    config = copy.deepcopy(config)
    change(config)
    assert code in lint_compose(config, profile)


def test_t0_10_a_folder_deeper_in_a_home_folder_is_allowed() -> None:
    config, profile = fixture("good_lab")
    mount("/home/somebody/work/attack-to-alert/lab/run/telemetry")(config)
    assert lint_compose(config, profile) == []


def test_t0_10_codes_are_sorted_without_repeats() -> None:
    config, profile = fixture("good_lab")
    for name in ("api", "db"):
        config["services"][name].update(privileged=True, restart="always", cap_add=["X"])
    config["services"]["api"]["ports"] = [port()]
    assert lint_compose(config, profile) == ["CL01", "CL07", "CL08", "CL10"]


DEV: list[tuple[str, Callable[[Config], None]]] = [
    ("no host address", service(ports=[port()])),
    ("every address", service(ports=[port(host_ip="0.0.0.0")])),
    ("IPv6 every address", service(ports=[port(host_ip="::")])),
    ("port of another project", service(ports=[port(host_ip="127.0.0.1", published="5432")])),
    ("a range", service(ports=[port(host_ip="127.0.0.1", published="8000-8010")])),
    ("a free port", service(ports=[{"mode": "ingress", "target": 1, "host_ip": "127.0.0.1"}])),
    ("host network", service(network_mode="host")),
    ("the socket", mount("/var/run/docker.sock")),
    ("weak build argument", service(build={"context": "..", "args": {"A2A_BUILD": "weak:C01.F1"}})),
]


@pytest.mark.parametrize(("name", "change"), DEV, ids=[row[0] for row in DEV])
def test_t0_10_dev_rules(name: str, change: Callable[[Config], None]) -> None:
    config, profile = fixture("good_dev")
    config = copy.deepcopy(config)
    change(config)
    assert lint_compose(config, profile) == ["CL13"]


@pytest.mark.xfail(
    strict=True,
    reason="SPEC 4.4 CL13 with 4.3 (a missing build name counts as weak): not refused today",
)
def test_t0_10_dev_service_that_is_built_without_a_build_name() -> None:
    config, profile = fixture("good_dev")
    service(build={"context": "..", "args": {}})(config)
    assert lint_compose(config, profile) == ["CL13"]
