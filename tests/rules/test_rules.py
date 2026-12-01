"""The twelve rule files against DETECTION section 2, typed here again, and SPEC 10.1."""

from __future__ import annotations

import json
import re
import uuid
from typing import Any

import pytest
import yaml

from tests.engine import reference
from tests.rules.fixtures import IDS, ROOT, RULES

M, H = 60_000, 3_600_000

# name, kind, group by (of each step), window, threshold, level, tags
TABLE: dict[str, tuple[str, str, tuple[tuple[str, ...], ...], int, int, str, list[str]]] = {
    "R01": ("cross_tenant_probe", "event_count", (("actor_uid",),), M, 5, "medium", ["t1213"]),
    "R02": ("foreign_row_answered", "single", ((),), 10 * M, 1, "critical", ["t1213"]),
    "R03": (
        "maker_approves",
        "temporal_ordered",
        (("actor_uid", "resource_uid"),) * 2,
        24 * H,
        1,
        "high",
        ["t1565.001", "t1657"],
    ),
    "R04": (
        "answered_without_decision",
        "absent_before",
        (("correlation_uid",),) * 2,
        10_000,
        1,
        "high",
        [],
    ),
    "R05": ("role_granted_by_non_admin", "single", ((),), 10 * M, 1, "critical", ["t1098"]),
    "R06": (
        "promoted_then_approves",
        "temporal_ordered",
        (("resource_uid",), ("actor_uid",)),
        15 * M,
        1,
        "high",
        ["t1098", "t1657"],
    ),
    "R07": ("token_for_someone_else", "single", ((),), 10 * M, 1, "critical", ["t1550.001"]),
    "R08": (
        "one_session_two_clients",
        "value_count",
        (("session_uid",),),
        10 * M,
        2,
        "high",
        ["t1550.001", "t1552.001"],
    ),
    "R09": ("audit_gap", "single", ((),), 10 * M, 1, "critical", ["t1070", "t1685"]),
    "R11": (
        "containment_not_carried_out",
        "absent_after",
        (("resource_uid",),) * 2,
        M,
        1,
        "high",
        [],
    ),
    "R12": (
        "revoked_session_still_works",
        "temporal_ordered",
        (("session_uid",),) * 2,
        15 * M,
        1,
        "critical",
        ["t1550.001"],
    ),
}

loaded = {ident: reference.load(RULES / f"{ident}.yml") for ident in IDS}


def test_there_are_twelve() -> None:
    assert sorted(p.stem for p in RULES.glob("R*.yml")) == IDS
    assert len({r.outer["name"] for r in loaded.values()}) == 12
    assert len({r.outer["id"] for r in loaded.values()}) == 12


@pytest.mark.parametrize("ident", sorted(TABLE))
def test_table_of_detection_section_2(ident: str) -> None:
    name, kind, group_by, window, threshold, level, tags = TABLE[ident]
    got = loaded[ident]
    assert got.rule is not None
    assert got.outer["name"] == name
    assert got.outer["level"] == level
    assert got.outer.get("tags", []) == [f"attack.{t}" for t in tags]
    rule = got.rule
    assert (rule.kind, rule.group_by, rule.timespan, rule.threshold) == (
        kind,
        group_by,
        window,
        threshold,
    )


def test_r04_reports_by_route() -> None:
    assert {i: r.rule.report_by for i, r in loaded.items() if r.rule and r.rule.report_by} == {
        "R04": ("unmapped.route",)
    }


def test_r10_is_silence() -> None:
    got = loaded["R10"]
    assert got.rule is None
    assert got.outer["name"] == "source_silent"
    assert got.outer["level"] == "high"
    assert got.sources == ("api", "idp", "respond", "collector")
    assert got.limit == 60_000
    assert got.outer["tags"] == ["attack.t1685"]


def test_sources_read() -> None:
    """R11 and R12 need `api` and `respond` (SPEC 10.1)."""
    assert {"api", "respond"} <= set(loaded["R11"].sources)
    assert {"api", "respond"} <= set(loaded["R12"].sources)


@pytest.mark.parametrize("ident", IDS)
def test_outer_document(ident: str) -> None:
    outer = loaded[ident].outer
    for key in ("title", "id", "name", "status", "description", "author", "license", "level"):
        assert outer[key], key
    assert str(uuid.UUID(outer["id"])) == outer["id"]
    assert outer["falsepositives"]
    assert outer["date"].isoformat() >= "2026-12-01"


@pytest.mark.parametrize("ident", IDS)
def test_page_of_the_rule(ident: str) -> None:
    """At most 30 lines: looks for, why, cannot see, look-alike, cheapest way around, first step."""
    lines = (RULES / "doc" / f"{ident}.md").read_text(encoding="utf-8").splitlines()
    assert len(lines) <= 30
    assert lines[0] == f"# {ident} {loaded[ident].outer['name']}"
    asked = [
        "Looks for",
        "Why",
        "Cannot see",
        "Look-alike",
        "Cheapest way around",
        "First step for an analyst",
    ]
    found = re.findall(r"^\| ([^|]+?) \|", "\n".join(lines), re.MULTILINE)
    assert [f for f in found if f in asked] == asked


def test_t4_18_tags_are_identifiers_in_force() -> None:
    """MITRE ATT&CK 20.1. Without the catalog the job `sources` asks the same question."""
    path = ROOT / "gov" / "catalogs" / "enterprise-attack-20.1.json"
    if not path.exists():
        pytest.skip("make verify-sources fetches the catalog")
    alive: set[str] = set()
    for item in json.loads(path.read_bytes())["objects"]:
        if item["type"] != "attack-pattern" or item.get("revoked"):
            continue
        if not item.get("x_mitre_deprecated"):
            alive |= {
                r["external_id"]
                for r in item["external_references"]
                if r["source_name"] == "mitre-attack"
            }
    used = {t.removeprefix("attack.").upper() for r in loaded.values() for t in tags(r.outer)}
    assert used
    assert used <= alive
    assert "T1562.008" not in alive


def tags(outer: dict[str, Any]) -> list[str]:
    return list(outer.get("tags", []))


def test_rules_without_extension_are_plain_sigma() -> None:
    """Only R04, R10 and R11 use the marked extensions."""
    extended = {i for i, r in loaded.items() if any(k.startswith("x-") for k in r.outer)}
    assert extended == {"R04", "R10", "R11"}


def test_no_rule_depends_on_what_the_fallback_reads_differently() -> None:
    """SPEC 10.12: RSigma answers MX17, MX26 and MX35 differently."""
    for ident in IDS:
        for doc in yaml.safe_load_all((RULES / f"{ident}.yml").read_text(encoding="utf-8")):
            for part in (doc.get("detection") or {}).values():
                for key, value in part.items() if isinstance(part, dict) else ():
                    assert not set(key.split("|")) & {"gt", "gte", "lt", "lte"}, ident
                    assert value is not False, ident
                    if "neq" in key:
                        # Both fields are in every event (SPEC 9.1), so neither can be missing.
                        assert key == "resource_tenant_uid|fieldref|neq"
                        assert value == "actor_tenant_uid"
