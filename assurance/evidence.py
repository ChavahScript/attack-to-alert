"""Evidence records: schema, digest, reading and writing (SPEC 12.1)."""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Iterable, Mapping
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from assurance.gov import Invalid
from assurance.status import KINDS, RESULTS, Record

FIELDS = (
    "id", "control", "kind", "result", "at", "digest", "population", "tested", "exceptions", "env",
    "commit", "run_url", "artefacts", "notes",
)  # fmt: skip
_HEX64 = re.compile(r"[0-9a-f]{64}")
_COMMIT = re.compile(r"[0-9a-f]{40}")


@dataclass(frozen=True)
class Evidence:
    id: str
    control: str
    kind: str
    result: str
    at: int
    digest: str
    population: int
    tested: int
    exceptions: int
    env: str
    commit: str
    run_url: str
    artefacts: tuple[dict[str, str], ...]
    notes: tuple[str, ...]

    def record(self) -> Record:
        return Record(
            self.control, self.kind, self.result, self.at, self.digest, self.population,
            self.tested, self.exceptions, self.env,
        )  # fmt: skip


def validate(raw: Mapping[str, Any]) -> Evidence:
    """A record as the schema allows it, or `Invalid` with what is wrong."""
    name = raw.get("id")
    if set(raw) != set(FIELDS):
        raise Invalid(f"evidence {name}: fields {sorted(set(raw) ^ set(FIELDS))}")
    numbers = [raw[k] for k in ("at", "population", "tested", "exceptions")]
    if not all(type(n) is int and n >= 0 for n in numbers):
        raise Invalid(f"evidence {name}: a number is missing or negative")
    if raw["tested"] > raw["population"]:
        raise Invalid(f"evidence {name}: tested more than it saw")
    if raw["kind"] not in KINDS or raw["result"] not in RESULTS:
        raise Invalid(f"evidence {name}: kind or result")
    if raw["env"] not in ("ci", "lab", "local"):
        raise Invalid(f"evidence {name}: env")
    if not _HEX64.fullmatch(str(raw["digest"])) or not _COMMIT.fullmatch(str(raw["commit"])):
        raise Invalid(f"evidence {name}: digest or commit")
    if raw["env"] == "ci" and not str(raw["run_url"]).startswith("https://"):
        raise Invalid(f"evidence {name}: ci without a run URL")
    if raw["result"] == "pass" and raw["population"] == 0:
        raise Invalid(f"evidence {name}: a pass that saw nothing")
    for item in raw["artefacts"]:
        if set(item) != {"path", "sha256"} or not _HEX64.fullmatch(str(item["sha256"])):
            raise Invalid(f"evidence {name}: artefact")
    if not re.fullmatch(r"C\d\d", str(raw["control"])) or not re.fullmatch(r"[\w.-]+", str(name)):
        raise Invalid(f"evidence {name}: control or id")
    return Evidence(
        **{**raw, "artefacts": tuple(raw["artefacts"]), "notes": tuple(map(str, raw["notes"]))}
    )


def write(folder: Path, evidence: Evidence) -> Path:
    validate(json.loads(json.dumps(asdict(evidence))))
    path = folder / evidence.control / f"{evidence.id}.json"
    if path.exists():
        raise FileExistsError(f"{path}: evidence is written once")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(asdict(evidence), indent=1, sort_keys=True) + "\n", encoding="utf-8")
    return path


def read_all(folder: Path) -> list[Evidence]:
    """Every record under `folder`, by id. A file that is no record, or is misplaced, stops."""
    out = []
    for path in sorted(folder.glob("C*/*.json")):
        try:
            evidence = validate(json.loads(path.read_text(encoding="utf-8")))
        except (ValueError, TypeError, KeyError) as error:
            raise Invalid(f"{path}: {error}") from None
        if (path.parent.name, path.stem) != (evidence.control, evidence.id):
            raise Invalid(f"{path}: another control or id inside")
        out.append(evidence)
    return out


def digest_of(files: Mapping[str, bytes], lab_id: str = "") -> str:
    """SHA-256 over `<path>` NUL `<sha256>` lines sorted by path, and the lab id for env `lab`."""
    lines = [f"{path}\0{hashlib.sha256(files[path]).hexdigest()}\n" for path in sorted(files)]
    if lab_id:
        lines.append(f"lab\0{lab_id}\n")
    return hashlib.sha256("".join(lines).encode("utf-8")).hexdigest()


def digest(root: Path, globs: Iterable[str], lab_id: str = "") -> str:
    files: dict[str, bytes] = {}
    for pattern in globs:
        found = [p for p in root.glob(pattern) if p.is_file() and "__pycache__" not in p.parts]
        if not found:
            raise Invalid(f"digest: {pattern} matches no file")
        files |= {p.relative_to(root).as_posix(): p.read_bytes() for p in found}
    return digest_of(files, lab_id)
