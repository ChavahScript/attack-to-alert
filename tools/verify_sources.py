"""`make verify-sources`: pins, licences and identifiers (docs/DATA-AND-TOOLS.md section 1).

    uv run python -m tools.verify_sources [--root DIR] [--offline]

Fetches missing catalogs first (62 MB, once), then checks everything without the network. Each
problem is one line; any line means exit code 1.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
import tomllib
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx

FOLDERS = ("gov/catalogs", "third_party")
SCANNED = ("rules", "scenarios", "gov")
FIELDS = frozenset(
    {
        "name",
        "kind",
        "version",
        "url",
        "licence",
        "licence_url",
        "may_redistribute",
        "attribution",
        "retrieved",
    }
)
KINDS = frozenset({"catalog", "tool", "action", "image"})
TECHNIQUE = re.compile(r"(?<![A-Za-z0-9])(?<!AML\.)T\d{4}(?:\.\d{3})?(?![0-9])", re.IGNORECASE)
SP800_53 = re.compile(
    r"(?<![A-Za-z0-9.-])(?:AC|AT|AU|CA|CM|CP|IA|IR|MA|MP|PE|PL|PM|PS|PT|RA|SA|SC|SI|SR)"
    r"-\d{1,2}(?:\(\d{1,2}\))?(?![0-9])"
)
CSF = re.compile(r"(?<![A-Za-z0-9.-])(?:GV|ID|PR|DE|RS|RC)\.[A-Z]{2}-\d{2}(?![0-9])")
USES = re.compile(r"^\s*(?:-\s*)?uses:\s*([^\s#]+)", re.MULTILINE)
DIGEST = re.compile(r"([a-z0-9./_-]+):([A-Za-z0-9._-]+)@sha256:([0-9a-f]{64})")


@dataclass(frozen=True)
class Catalogs:
    """Identifiers and whether they may still be used. None: that catalog is not here."""

    techniques: dict[str, str] | None
    sp800_53: dict[str, bool] | None
    csf: dict[str, bool] | None


def load(root: Path) -> list[dict[str, Any]]:
    with (root / "SOURCES.toml").open("rb") as file:
        return tomllib.load(file)["source"]


def verify(root: Path, tracked: frozenset[str] | None = None) -> list[str]:
    """Every problem, as text. `tracked` are git's files; read from git if not given."""
    sources = load(root)
    files = tracked if tracked is not None else tracked_files(root)
    found = [*_entries(sources), *_hashes(root, sources), *_unlisted(root, sources)]
    found += _redistributed(sources, files)
    found += _pins(root, sources)
    found += _identifiers(root, _catalogs(root, sources))
    return found


def tracked_files(root: Path) -> frozenset[str]:
    out = subprocess.run(
        ["git", "-C", str(root), "ls-files", "-z"], check=True, capture_output=True
    ).stdout
    return frozenset(name for name in out.decode("utf-8").split("\0") if name)


def _entries(sources: list[dict[str, Any]]) -> Iterator[str]:
    for source in sources:
        name = source.get("name", "?")
        missing = sorted(FIELDS - source.keys())
        if missing:
            yield f"entry: {name} lacks {', '.join(missing)}"
        if source.get("kind") not in KINDS:
            yield f"entry: {name} has an unknown kind"
        if source.get("kind") in ("catalog", "tool") and not {"path", "sha256"} <= source.keys():
            yield f"entry: {name} lacks path or sha256"


def sha256(path: Path) -> str:
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def _hashes(root: Path, sources: list[dict[str, Any]]) -> Iterator[str]:
    for source in sources:
        if "path" not in source:
            continue
        path = root / source["path"]
        if not path.exists():
            if source["kind"] == "catalog":
                yield f"missing file: {source['path']}"
        elif sha256(path) != source["sha256"]:
            yield f"wrong hash: {source['path']}"


def _unlisted(root: Path, sources: list[dict[str, Any]]) -> Iterator[str]:
    listed = {s["path"] for s in sources if "path" in s}
    # What a listed archive was unpacked into stands beside it, in a folder of the same name.
    unpacked = tuple(f"{p.removesuffix('.tar.gz')}/" for p in listed if p.endswith(".tar.gz"))
    for folder in FOLDERS:
        for path in sorted((root / folder).rglob("*")):
            name = path.relative_to(root).as_posix()
            if path.is_file() and name not in listed and not name.startswith(unpacked):
                yield f"unlisted file: {name}"


def _redistributed(sources: list[dict[str, Any]], tracked: frozenset[str]) -> Iterator[str]:
    for source in sources:
        if source.get("may_redistribute") is not True and source.get("path") in tracked:
            yield f"may not be redistributed, but git tracks it: {source['path']}"


def _pins(root: Path, sources: list[dict[str, Any]]) -> Iterator[str]:
    """Actions and images in use are exactly the pinned ones."""
    actions = {(s["name"], s["commit"]) for s in sources if s.get("kind") == "action"}
    images = {(s["name"], s["sha256"]) for s in sources if s.get("kind") == "image"}
    workflows = sorted((root / ".github" / "workflows").glob("*.y*ml"))
    for path in workflows:
        for use in USES.findall(path.read_text(encoding="utf-8")):
            name, _, commit = use.partition("@")
            repository = "/".join(name.split("/")[:2])
            if not use.startswith("./") and (repository, commit) not in actions:
                yield f"unpinned action: {use} in {path.name}"
    for path in (*workflows, root / "lab" / "Dockerfile", root / "lab" / "compose.yaml"):
        if not path.exists():
            continue
        for name, _, digest in DIGEST.findall(path.read_text(encoding="utf-8")):
            if (name, digest) not in images:
                yield f"image is not the pinned one: {name} in {path.name}"


def _catalogs(root: Path, sources: list[dict[str, Any]]) -> Catalogs:
    def read(part: str) -> Any:
        for source in sources:
            path = root / source.get("path", "-")
            if part in source.get("path", "") and path.exists():
                return json.loads(path.read_bytes())
        return None

    attack, sp, csf = read("enterprise-attack"), read("SP-800-53"), read("CSF_v2.0")
    return Catalogs(
        _techniques(attack) if attack else None,
        dict(_oscal(sp["catalog"])) if sp else None,
        dict(_oscal(csf["catalog"])) if csf else None,
    )


def _techniques(bundle: dict[str, Any]) -> dict[str, str]:
    """Identifier to `ok`, `revoked` or `deprecated`. An active one wins over an old namesake."""
    out: dict[str, str] = {}
    for item in bundle["objects"]:
        if item.get("type") != "attack-pattern":
            continue
        state = "revoked" if item.get("revoked") else "ok"
        if state == "ok" and item.get("x_mitre_deprecated"):
            state = "deprecated"
        for reference in item.get("external_references", []):
            if reference.get("source_name") == "mitre-attack":
                name = reference["external_id"]
                if out.get(name) != "ok":
                    out[name] = state
    return out


def _oscal(node: dict[str, Any]) -> Iterator[tuple[str, bool]]:
    """Label of each control and whether it is in force."""
    for control in node.get("controls", []):
        props = control.get("props", [])
        labels = {p["value"] for p in props if p["name"] == "label"} | {control["id"].upper()}
        alive = not any(p["name"] == "status" and "withdrawn" in p["value"].lower() for p in props)
        for label in labels:
            yield label, alive
        yield from _oscal(control)
    for group in node.get("groups", []):
        yield from _oscal(group)


def _identifiers(root: Path, catalogs: Catalogs) -> Iterator[str]:
    for folder in SCANNED:
        for path in sorted((root / folder).rglob("*")):
            name = path.relative_to(root).as_posix()
            # What Python writes beside a module it has imported is no file of this repository.
            if not path.is_file() or name.startswith(FOLDERS[0]) or "__pycache__" in path.parts:
                continue
            try:
                text = path.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                yield f"not text: {name}"
                continue
            yield from _in_text(name, text, catalogs)


def _in_text(name: str, text: str, catalogs: Catalogs) -> Iterator[str]:
    if catalogs.techniques is not None:
        for technique in sorted({m.upper() for m in TECHNIQUE.findall(text)}):
            state = catalogs.techniques.get(technique, "unknown")
            if state != "ok":
                yield f"{state} ATT&CK identifier {technique} in {name}"
    for pattern, known, label in (
        (SP800_53, catalogs.sp800_53, "SP 800-53"),
        (CSF, catalogs.csf, "CSF"),
    ):
        if known is not None:
            for found in sorted(set(pattern.findall(text))):
                if found not in known:
                    yield f"unknown {label} identifier {found} in {name}"
                elif not known[found]:
                    yield f"withdrawn {label} identifier {found} in {name}"


def fetch(root: Path) -> None:
    """Download missing catalogs. A file with another hash is never put in place."""
    for source in load(root):
        path = root / source.get("path", "-")
        if source["kind"] != "catalog" or path.exists():
            continue
        path.parent.mkdir(parents=True, exist_ok=True)
        part = path.with_name(path.name + ".part")
        print(f"fetching {source['name']} {source['version']}, {source['bytes']} bytes")
        try:
            _download(source["url"], part, source["bytes"])
            if sha256(part) != source["sha256"]:
                raise ValueError(f"{source['name']}: the download has another hash")
            part.replace(path)
        finally:
            part.unlink(missing_ok=True)


def _download(url: str, target: Path, size: int) -> None:
    headers = {"User-Agent": "attack-to-alert"}
    with httpx.stream("GET", url, headers=headers, timeout=60) as answer:
        answer.raise_for_status()
        written = 0
        with target.open("wb") as file:
            for chunk in answer.iter_bytes():
                written += len(chunk)
                if written > size:
                    raise ValueError(f"{url} is longer than {size} bytes")
                file.write(chunk)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--offline", action="store_true", help="fetch nothing")
    args = parser.parse_args()
    if not args.offline:
        fetch(args.root)
    problems = verify(args.root)
    for problem in problems:
        print(problem)
    print(f"{len(load(args.root))} sources, {len(problems)} problems")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
