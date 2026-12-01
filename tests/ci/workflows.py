"""T5.03 as a function of a workflow's text, so that a bad file can be judged by the same rules."""

from __future__ import annotations

import re
from typing import Any

import yaml

SHA = re.compile(r"[^@\s]+@[0-9a-f]{40}")
DIGEST = re.compile(r"\S+@sha256:[0-9a-f]{64}")
PIPED = re.compile(r"\b(curl|wget)\b[^\n|]*\|\s*(sudo\s+)?(ba|z|da)?sh\b")
TRIGGERS = {"pull_request_target", "workflow_run"}


def problems(text: str) -> list[str]:
    found = []
    raw: dict[Any, Any] = yaml.safe_load(text)
    if not isinstance(raw, dict) or not raw.get("jobs"):
        return ["no jobs"]
    if raw.get("permissions") != {}:
        found.append("permissions at the top are not {}")
    triggers = raw.get("on", raw.get(True))  # YAML 1.1 reads the word `on` as true
    names = {triggers} if isinstance(triggers, str) else set(triggers or ())
    found += [f"trigger {name}" for name in sorted(names & TRIGGERS)]
    if re.search(r"\$\{\{[^}]*\bsecrets\b", text) or "secrets." in text:
        found.append("a secret")
    if "secrets: inherit" in text:
        found.append("secrets are handed on")
    if "docker push" in text or re.search(r"docker\s+buildx\s+build[^\n]*--push", text):
        found.append("docker push")
    if PIPED.search(text.replace("\\\n", " ")):
        found.append("a download piped into a shell")
    for name, job in raw["jobs"].items():
        found += [f"{name}: {p}" for p in _job(job)]
    return found


def _job(job: dict[str, Any]) -> list[str]:
    found = []
    runner = job.get("runs-on", [])
    if "uses" not in job and "self-hosted" in ([runner] if isinstance(runner, str) else runner):
        found.append("a self-hosted runner")
    if isinstance(runner, str) and ("${{" in runner or "self-hosted" in runner):
        found.append("a runner that is not named")
    if isinstance(job.get("permissions"), str):
        found.append("permissions given as one word")
    uses = [job["uses"]] if "uses" in job else []
    uses += [step["uses"] for step in job.get("steps", []) if "uses" in step]
    for use in uses:
        if not (use.startswith("./") or SHA.fullmatch(use)):
            found.append(f"not pinned: {use}")
    for step in job.get("steps", []):
        use, given = str(step.get("uses", "")), step.get("with") or {}
        checkout = use.startswith("actions/checkout@")
        if checkout and given.get("persist-credentials") is not False:
            found.append("checkout keeps its credentials")
        if use.startswith("docker://"):
            found.append("a container action")
    images = [s.get("image", "") for s in (job.get("services") or {}).values()]
    container = job.get("container")
    if container:
        images.append(container if isinstance(container, str) else container.get("image", ""))
    found += [f"no digest: {image}" for image in images if not DIGEST.fullmatch(image)]
    return found
