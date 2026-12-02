"""The files around the Helm chart, read as text: no helm, no cluster, no Docker."""

from __future__ import annotations

import re
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
CHART = ROOT / "deploy" / "helm" / "a2a-payables"
SCRIPT = (ROOT / "scripts" / "k8s_smoke.sh").read_text(encoding="utf-8")
KIND = yaml.safe_load((ROOT / "deploy" / "kind" / "kind-config.yaml").read_text(encoding="utf-8"))


def test_the_chart_holds_the_migrations_of_the_database() -> None:
    """The chart cannot reach `../../migrations`, so it carries copies; they must not drift."""
    copies = {p.name: p.read_bytes() for p in (CHART / "files" / "migrations").iterdir()}
    assert sorted(copies) == ["001_roles.sql", "002_schema.sql", "010_passwords.sh", "020_seed.sh"]
    for name, text in copies.items():
        assert (ROOT / "migrations" / name).read_bytes() == text, f"{name} differs: copy it again"


def test_every_database_script_of_the_migrations_is_in_the_chart() -> None:
    wanted = {p.name for p in (ROOT / "migrations").iterdir() if p.suffix in {".sql", ".sh"}}
    assert wanted == {p.name for p in (CHART / "files" / "migrations").iterdir()}


def test_the_database_image_is_the_one_of_the_lab() -> None:
    compose = yaml.safe_load((ROOT / "lab" / "compose.yaml").read_text(encoding="utf-8"))
    values = yaml.safe_load((CHART / "values.yaml").read_text(encoding="utf-8"))
    assert values["database"]["image"] == compose["x-db"]["image"]
    assert re.fullmatch(r"\S+@sha256:[0-9a-f]{64}", values["database"]["image"])
    assert values["database"]["uid"] == int(compose["x-db"]["user"].split(":")[0])
    assert values["app"]["uid"] == 10001  # the user of lab/Dockerfile


def test_the_node_image_is_pinned_and_nothing_is_published() -> None:
    (node,) = KIND["nodes"]
    assert re.fullmatch(r"kindest/node:v[0-9.]+@sha256:[0-9a-f]{64}", node["image"])
    assert KIND["networking"]["apiServerAddress"] == "127.0.0.1"
    assert "extraPortMappings" not in node


def test_no_file_of_the_deployment_names_a_host_port_of_another_project() -> None:
    for path in [
        *CHART.rglob("*"),
        *(ROOT / "deploy" / "kind").rglob("*"),
        ROOT / "scripts" / "k8s_smoke.sh",
    ]:
        if path.is_file():
            text = path.read_text(encoding="utf-8")
            assert not re.search(r"hostPort|nodePort|hostNetwork|5433|5434", text), path
            assert "127.0.0.1:5432" not in text, path


def test_the_script_builds_and_deploys_the_fixed_build_only() -> None:
    assert "--build-arg A2A_BUILD=main" in SCRIPT
    assert "-f lab/Dockerfile" in SCRIPT
    for forbidden in (
        "weak.sh",
        "make weak",
        "lab_up",
        "lab-up",
        "drift",
        "aws ",
        "tofu",
        "terraform",
        "docker push",
    ):
        assert forbidden not in SCRIPT, forbidden
    # Only the loopback of this machine, and the cluster is the script's own.
    assert "--address 127.0.0.1" in SCRIPT
    assert "--kubeconfig" in SCRIPT
    assert '--name "$CLUSTER"' in SCRIPT


def test_the_script_leaves_nothing_behind() -> None:
    assert "trap cleanup EXIT" in SCRIPT
    for step in ("helm uninstall", "kind delete cluster"):
        assert step in SCRIPT
    assert "rm -rf" not in SCRIPT


def test_the_namespace_enforces_the_restricted_pod_security_standard() -> None:
    assert "pod-security.kubernetes.io/enforce=restricted" in SCRIPT
