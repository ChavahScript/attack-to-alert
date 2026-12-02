"""`helm lint` and `helm template` on the chart (make chart-test). Nothing is installed.

A test of this file needs the `helm` command and fails with the way to get it, never skips: the
job that runs it says that the chart was looked at.
"""

from __future__ import annotations

import base64
import shutil
import subprocess
from collections import Counter
from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
CHART = ROOT / "deploy" / "helm" / "a2a-payables"
pytestmark = pytest.mark.k8s
KEYS = {
    "postgres.password",
    "payables_app.password",
    "payables_respond.password",
    "collector_ro.password",
    "harness_ro.password",
    "hash.key",
    "link.key",
}


def helm(*arguments: str) -> str:
    if shutil.which("helm") is None:
        pytest.fail("helm is not installed: brew install helm", pytrace=False)
    done = subprocess.run(
        ["helm", *arguments], capture_output=True, text=True, timeout=120, check=False
    )
    assert done.returncode == 0, done.stdout + done.stderr
    return done.stdout


def render(*sets: str) -> list[dict[str, Any]]:
    arguments = [a for s in sets for a in ("--set", s)]
    text = helm("template", "a2a", str(CHART), "--namespace", "a2a", *arguments)
    return [d for d in yaml.safe_load_all(text) if d]


def of_kind(documents: list[dict[str, Any]], kind: str) -> list[dict[str, Any]]:
    return [d for d in documents if d["kind"] == kind]


def pods(documents: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """Pod template of each workload, by name."""
    return {
        d["metadata"]["name"]: d["spec"]["template"]["spec"]
        for d in [*of_kind(documents, "Deployment"), *of_kind(documents, "StatefulSet")]
    }


def containers(pod: dict[str, Any]) -> list[dict[str, Any]]:
    return [*pod.get("initContainers", []), *pod["containers"]]


def test_helm_lint_is_clean() -> None:
    assert "0 chart(s) failed" in helm("lint", "--strict", str(CHART))


def test_what_is_rendered() -> None:
    documents = render()
    kinds = Counter(d["kind"] for d in documents)
    assert kinds == {
        "ConfigMap": 1,
        "Deployment": 2,
        "NetworkPolicy": 3,
        "Secret": 1,
        "Service": 3,
        "StatefulSet": 1,
    }
    assert set(pods(documents)) == {"a2a-api", "idp", "a2a-db"}


def test_the_issuer_service_has_the_name_the_api_reads() -> None:
    services = {d["metadata"]["name"]: d for d in of_kind(render(), "Service")}
    assert {"idp", "a2a-api", "a2a-db"} == set(services)
    assert services["idp"]["spec"]["ports"][0]["port"] == 8081
    # payables/config.py: ISSUER = "http://idp:8081/"
    config = (ROOT / "payables" / "config.py").read_text(encoding="utf-8")
    assert 'ISSUER = "http://idp:8081/"' in config


def test_no_service_is_reachable_from_outside_the_cluster() -> None:
    for service in of_kind(render(), "Service"):
        assert service["spec"].get("type", "ClusterIP") == "ClusterIP"


def test_every_container_is_locked_down_as_in_the_compose_file() -> None:
    for name, pod in pods(render()).items():
        assert pod["automountServiceAccountToken"] is False, name
        assert pod["enableServiceLinks"] is False, name
        assert pod["securityContext"]["runAsNonRoot"] is True, name
        assert pod["securityContext"]["seccompProfile"] == {"type": "RuntimeDefault"}, name
        assert not {"hostNetwork", "hostPID", "hostIPC"} & set(pod), name
        for container in containers(pod):
            context = container["securityContext"]
            assert context["allowPrivilegeEscalation"] is False, (name, container["name"])
            assert context["readOnlyRootFilesystem"] is True, (name, container["name"])
            assert context["capabilities"] == {"drop": ["ALL"]}, (name, container["name"])
            assert not context.get("privileged"), (name, container["name"])
            assert all("hostPort" not in port for port in container.get("ports", []))
        for container in pod["containers"]:
            assert container["resources"]["limits"]["memory"], name


def test_images_are_the_built_one_and_the_pinned_database() -> None:
    app = "a2a-app:k8s-smoke"
    images = {name: {c["image"] for c in containers(pod)} for name, pod in pods(render()).items()}
    assert images["idp"] == {app}
    assert app in images["a2a-api"]
    assert app in images["a2a-db"]
    for image in (images["a2a-api"] | images["a2a-db"]) - {app}:
        assert "@sha256:" in image
    assert {c["image"] for c in containers(pods(render("image.tag=x"))["idp"])} == {"a2a-app:x"}


def test_the_api_receives_three_secret_files_and_no_more() -> None:
    api = pods(render())["a2a-api"]
    secret = next(v for v in api["volumes"] if v["name"] == "secrets")["secret"]
    assert {i["key"] for i in secret["items"]} == {"payables_app.password", "hash.key", "link.key"}
    mounts = {m["mountPath"] for m in api["containers"][0]["volumeMounts"]}
    assert mounts == {"/app/lab/run/secrets", "/app/lab/run/log", "/tmp"}


def test_the_database_gets_the_migrations_and_the_seed_before_its_first_start() -> None:
    documents = render()
    config = of_kind(documents, "ConfigMap")[0]
    assert sorted(config["data"]) == [
        "001_roles.sql",
        "002_schema.sql",
        "010_passwords.sh",
        "020_seed.sh",
    ]
    database = pods(documents)["a2a-db"]
    (seed,) = database["initContainers"]
    assert seed["args"][:3] == ["payables.seed", "--seed", "1"]
    mounts = {m["mountPath"] for m in database["containers"][0]["volumeMounts"]}
    assert {"/docker-entrypoint-initdb.d", "/run/a2a", "/run/a2a/secrets"} <= mounts
    initdb = next(v for v in database["volumes"] if v["name"] == "migrations")["configMap"]
    assert initdb["defaultMode"] == 0o555  # the shell scripts must be executable


def test_the_generated_secret_holds_every_key_at_a_usable_length() -> None:
    (secret,) = of_kind(render(), "Secret")
    assert set(secret["data"]) == KEYS
    for key, value in secret["data"].items():
        assert len(base64.b64decode(value)) >= 16, key  # payables/config.py: key_file
    again = of_kind(render(), "Secret")[0]["data"]
    assert again != secret["data"], "a render makes new values; an upgrade keeps the installed ones"


def test_an_existing_secret_replaces_the_generated_one() -> None:
    documents = render("secrets.existingSecret=mine")
    assert of_kind(documents, "Secret") == []
    for pod in pods(documents).values():
        names = [v["secret"]["secretName"] for v in pod["volumes"] if "secret" in v]
        assert set(names) <= {"mine"}
    api = pods(documents)["a2a-api"]
    assert [v["secret"]["secretName"] for v in api["volumes"] if "secret" in v] == ["mine"]


def test_the_database_claims_storage_unless_told_not_to() -> None:
    (database,) = of_kind(render(), "StatefulSet")
    assert database["spec"]["volumeClaimTemplates"][0]["spec"]["resources"]["requests"] == {
        "storage": "1Gi"
    }
    (plain,) = of_kind(render("database.storage.persistent=false"), "StatefulSet")
    assert "volumeClaimTemplates" not in plain["spec"]
    assert {"name": "data", "emptyDir": {}} in plain["spec"]["template"]["spec"]["volumes"]


def test_only_the_api_may_open_the_database_and_the_issuer() -> None:
    policies = {d["metadata"]["name"]: d["spec"] for d in of_kind(render(), "NetworkPolicy")}
    for name, port in (("a2a-db", 5432), ("a2a-idp", 8081)):
        spec = policies[name]
        (rule,) = spec["ingress"]
        assert rule["from"] == [
            {"podSelector": {"matchLabels": {"app.kubernetes.io/name": "a2a-api"}}}
        ]
        assert rule["ports"] == [{"protocol": "TCP", "port": port}]
        assert spec["policyTypes"] == ["Ingress"]
    assert of_kind(render("networkPolicy.enabled=false"), "NetworkPolicy") == []
