"""Framework identifiers of controls.yaml against the pinned files (T6.06).

An identifier that is not in the file, or is withdrawn there, is an error. Nothing is counted.
"""

from __future__ import annotations

import csv
import json
from collections.abc import Iterable, Iterator
from pathlib import Path
from typing import Any

from assurance.gov import ControlFile, Invalid

CATALOGS = {
    "csf": "NIST_CSF_v2.0_catalog.json",
    "sp800_53": "NIST_SP-800-53_rev5_catalog-min.json",
    "asvs": "OWASP_ASVS_5.0.0_en.csv",
}


def load(folder: Path) -> dict[str, dict[str, bool]]:
    """For each catalog its identifiers, and whether they are in force."""
    out = {}
    for key, name in CATALOGS.items():
        path = folder / name
        if not path.exists():
            raise Invalid(f"{path} is missing: make verify-sources fetches it")
        if key == "asvs":
            with path.open(encoding="utf-8-sig", newline="") as file:
                out[key] = {row["req_id"]: True for row in csv.DictReader(file)}
        else:
            out[key] = dict(_oscal(json.loads(path.read_bytes())["catalog"]))
        if not out[key]:
            raise Invalid(f"{path} holds no identifier")
    return out


def _oscal(node: dict[str, Any]) -> Iterator[tuple[str, bool]]:
    for control in node.get("controls", []):
        props = control.get("props", [])
        withdrawn = any(
            p.get("name") == "status" and "withdrawn" in str(p.get("value")).lower() for p in props
        )
        # The label with a class is padded (AC-03); the one without is the name in use.
        labels = {p["value"] for p in props if p.get("name") == "label" and "class" not in p}
        labels.add(_usual(control["id"]))
        for label in labels:
            yield label, not withdrawn
        yield from _oscal(control)
    for group in node.get("groups", []):
        yield from _oscal(group)


def _usual(identifier: str) -> str:
    """`ac-2.1` is AC-2(1); CSF ids are written as they are."""
    base, dot, number = identifier.partition(".")
    if dot and number.isdigit() and "-" in base:
        return f"{base.upper()}({number})"
    return identifier.upper()


def problems(controls: Iterable[ControlFile], catalogs: dict[str, dict[str, bool]]) -> list[str]:
    found = []
    for control in controls:
        for key, known in catalogs.items():
            for identifier in control.maps[key]:
                if identifier not in known:
                    found.append(f"{control.id}: {identifier} is not in {CATALOGS[key]}")
                elif not known[identifier]:
                    found.append(f"{control.id}: {identifier} is withdrawn")
    return found
