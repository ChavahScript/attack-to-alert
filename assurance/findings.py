"""What a scanner said, in one form (docs/TESTING.md section 7). Pure: text in, document out.

A document that looked at nothing, or at less than it should have, is refused: a scanner that was
pointed at an empty folder answers "no findings" too.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import asdict, dataclass, field
from datetime import datetime
from typing import Any

KINDS = ("vulnerability", "code", "workflow", "secret")


class NothingScanned(ValueError):
    """The scanner looked at nothing, or at too little."""


@dataclass(frozen=True)
class Finding:
    """One finding. `place` is a package or a file; `key` names it in suppressions.yaml."""

    kind: str
    id: str
    place: str
    target: str
    version: str = ""
    fixed: str = ""
    published: str = ""  # date, if the source says one
    line: int = 0
    kev: bool = False
    automatable: bool = False  # SSVC; missing counts as no
    impact: str = "total"  # SSVC; missing counts as total

    @property
    def key(self) -> str:
        return f"{self.kind}:{self.id}:{self.target}:{self.place}"


@dataclass(frozen=True)
class Document:
    name: str  # the job
    tool: str
    target: str
    unit: str
    scanned: int
    expected: int
    written: int
    db_built: str = ""  # empty when the tool has no database
    findings: tuple[Finding, ...] = field(default_factory=tuple)


def document(
    name: str,
    tool: str,
    target: str,
    unit: str,
    scanned: int,
    findings: Iterable[Finding],
    expected: int = 1,
    db_built: str = "",
) -> Document:
    made = tuple(findings)
    if scanned < max(1, expected):
        raise NothingScanned(
            f"{name}: {scanned} {unit} scanned, at least {max(1, expected)} wanted"
        )
    return Document(name, tool, target, unit, scanned, expected, len(made), db_built, made)


def dump(doc: Document) -> str:
    return json.dumps(asdict(doc), indent=1, sort_keys=True) + "\n"


def parse(text: str) -> Document:
    """A document as a job wrote it. The number of findings must be the number it wrote."""
    raw = json.loads(text)
    doc = Document(**{**raw, "findings": tuple(Finding(**f) for f in raw["findings"])})
    if doc.written != len(doc.findings):
        raise ValueError(f"{doc.name}: {len(doc.findings)} findings, {doc.written} were written")
    if doc.scanned < max(1, doc.expected):
        raise NothingScanned(f"{doc.name}: {doc.scanned} {doc.unit} scanned")
    if any(f.kind not in KINDS for f in doc.findings):
        raise ValueError(f"{doc.name}: a finding of an unknown kind")
    return doc


def semgrep(name: str, raw: Mapping[str, Any], expected: int = 1) -> Document:
    errors = [e for e in raw["errors"] if e.get("level") == "error"]
    if errors:
        raise ValueError(f"{name}: semgrep reports {len(errors)} errors: {errors[0]['message']}")
    found = [
        Finding(
            "code",
            str(r["check_id"]).removeprefix("rules.semgrep."),
            r["path"],
            "repository",
            line=int(r["start"]["line"]),
        )
        for r in raw["results"]
    ]
    scanned = len(raw["paths"]["scanned"])
    return document(
        name, f"semgrep {raw['version']}", "repository", "files", scanned, found, expected
    )


def pip_audit(raw: Mapping[str, Any], expected: int, now: datetime, version: str) -> Document:
    seen = [d for d in raw["dependencies"] if "skip_reason" not in d]
    found = [
        Finding(
            "vulnerability",
            v["id"],
            d["name"],
            "uv.lock",
            version=d["version"],
            fixed=", ".join(v.get("fix_versions", [])),
        )
        for d in seen
        for v in d["vulns"]
    ]
    # pip-audit asks a service for each package and has no database file: built now.
    return document(
        "deps-pip-audit", f"pip-audit {version}", "uv.lock", "packages", len(seen), found, expected,
        now.isoformat(),
    )  # fmt: skip


def osv(raw: Mapping[str, Any], expected: int, now: datetime, version: str) -> Document:
    packages = [p for r in raw.get("results") or [] for p in r["packages"]]
    found = [
        Finding(
            "vulnerability",
            v["id"],
            p["package"]["name"],
            "uv.lock",
            version=p["package"]["version"],
            published=str(v.get("published", ""))[:10],
        )
        for p in packages
        for v in p.get("vulnerabilities") or []
    ]
    return document(
        "deps-osv", f"osv-scanner {version}", "uv.lock", "packages", len(packages), found, expected,
        now.isoformat(),
    )  # fmt: skip


def components(sbom: Mapping[str, Any]) -> set[str]:
    """Names of the packages of a CycloneDX document (not files, not the operating system)."""
    return {
        _normal(c["name"])
        for c in sbom.get("components") or []
        if c.get("type") == "library" or str(c.get("purl", "")).startswith("pkg:")
    }


def _normal(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def missing_packages(sbom: Mapping[str, Any], locked: Sequence[str]) -> list[str]:
    """T5.06: packages of the lock file that the SBOM does not list."""
    listed = components(sbom)
    return [name for name in locked if _normal(name) not in listed]


def grype(
    name: str, target: str, raw: Mapping[str, Any], sbom: Mapping[str, Any], expected: int
) -> Document:
    found = [
        Finding(
            "vulnerability",
            m["vulnerability"]["id"],
            m["artifact"]["name"],
            target,
            version=m["artifact"]["version"],
            fixed=", ".join(m["vulnerability"].get("fix", {}).get("versions", [])),
            kev=bool(m["vulnerability"].get("knownExploited")),
        )
        for m in raw["matches"]
    ]
    built = _built(raw["descriptor"])
    if not built:
        raise ValueError(f"{name}: grype does not say how old its database is")
    tool = f"grype {raw['descriptor']['version']}"
    scanned = len(components(sbom))
    return document(name, tool, target, "components", scanned, found, expected, built)


def _built(descriptor: Mapping[str, Any]) -> str:
    """When the database was built, wherever this version of the tool writes it."""
    db = descriptor.get("db") or {}
    for place in (db, db.get("status") or {}):
        if place.get("built"):
            return str(place["built"])
    return ""


_COMMITS = re.compile(r"(\d+) commits scanned")


def gitleaks(raw: Sequence[Mapping[str, Any]], log: str, expected: int, version: str) -> Document:
    """The secret itself is never copied. The report is made with --redact besides."""
    commits = _COMMITS.search(re.sub(r"\x1b\[[0-9;]*m", "", log))
    found = [
        Finding(
            "secret", r["RuleID"], f"{r['File']}@{r['Commit'][:12]}", "history",
            line=int(r["StartLine"]),
        )
        for r in raw
    ]  # fmt: skip
    scanned = int(commits[1]) if commits else 0
    return document(
        "secrets", f"gitleaks {version}", "history", "commits", scanned, found, expected
    )


def zizmor(raw: Sequence[Mapping[str, Any]], files: int, expected: int, version: str) -> Document:
    found = []
    for r in raw:
        if r.get("ignored"):
            continue
        first = r["locations"][0]
        path = next(iter(first["symbolic"]["key"].values()))["verbatim_path"]
        line = int(first["concrete"]["location"]["start_point"]["row"]) + 1
        found.append(Finding("workflow", r["ident"], path, "workflows", line=line))
    return document(
        "workflows", f"zizmor {version}", "workflows", "workflow files", files, found, expected
    )


def age_days(doc: Document, now: datetime) -> float:
    """Age of the tool's database. No date, or a date in the future, is an error."""
    built = datetime.fromisoformat(doc.db_built)
    if built.tzinfo is None:
        raise ValueError(f"{doc.name}: the date of the database has no time zone")
    age = (now - built).total_seconds() / 86_400
    if age < -0.1:
        raise ValueError(f"{doc.name}: the database is from the future")
    return age
