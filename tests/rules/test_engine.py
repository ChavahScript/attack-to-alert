"""T4.17 and T4.19: the twelve rules in the engine, on their fixtures and the late variants."""

from __future__ import annotations

from typing import Any

import pytest

from tests.rules.fixtures import (
    BASE,
    EXPECTED,
    IDS,
    RULES,
    Line,
    Tick,
    late_variants,
    read,
)
from tests.support import needs

needs("engine/run.py", "engine/load.py", "engine/window.py", "engine/absence.py")

from engine.load import load_file, load_rules  # noqa: E402
from engine.run import Engine  # noqa: E402
from engine.store import Change  # noqa: E402
from tests.engine.driver import engine_event  # noqa: E402


class Played:
    """One rule, or all twelve, over the lines of a fixture. Lateness as in SPEC 1.1."""

    def __init__(self, ident: str | None, lines: list[Line]) -> None:
        if ident is None:
            rules, refused = load_rules(RULES)
            assert refused == []
        else:
            rules = [load_file(RULES / f"{ident}.yml")]
        self.engine = Engine(rules)
        self.in_stream: list[Change] = []
        self.alerts: list[dict[str, Any]] = []
        for line in lines:
            if isinstance(line, Tick):
                self._say(self.engine.tick(line.now), line.now)
            else:
                self._say(self.engine.push(engine_event(line)), line.logged_time)
        last = lines[-1]
        end = last.now if isinstance(last, Tick) else last.logged_time
        streamed = len(self.in_stream)
        self._say(self.engine.finish(), end)
        self.changes, self.in_stream = self.in_stream, self.in_stream[:streamed]

    def _say(self, changes: list[Change], at: int) -> None:
        self.in_stream += changes
        self.alerts += [self.engine.alert(c, at, at + 500) for c in changes]

    def points(self, ident: str) -> set[tuple[tuple[str, ...], int]]:
        state: Any = (self.engine.states | self.engine.silences)[ident]
        return {(p.group, p.time - BASE) for p in state.episodes.all_points()}

    def opened(self) -> list[str]:
        return [c.rule_id for c in self.changes if c.kind == "OPEN"]


@pytest.mark.parametrize("ident", IDS)
def test_t4_17_fires(ident: str) -> None:
    played = Played(ident, read(ident, "tp"))
    assert played.points(ident) == EXPECTED[ident]
    assert played.opened()
    assert not any(c.late for c in played.changes)


@pytest.mark.parametrize("ident", IDS)
def test_t4_17_stays_quiet(ident: str) -> None:
    played = Played(ident, read(ident, "tn"))
    assert played.changes == []


@pytest.mark.parametrize("ident", IDS)
def test_t4_17_late_variants_still_fire(ident: str) -> None:
    for lines in late_variants(read(ident, "tp")):
        played = Played(ident, lines)
        assert played.points(ident) == EXPECTED[ident]
        assert played.opened()


@pytest.mark.parametrize("ident", IDS)
def test_t4_17_late_variants_stay_quiet(ident: str) -> None:
    """No alert opens at any moment: R04 and R11 wait for what is still allowed to come."""
    for lines in late_variants(read(ident, "tn")):
        assert Played(ident, lines).changes == []


@pytest.mark.parametrize("ident", IDS)
def test_true_negatives_are_quiet_under_all_twelve(ident: str) -> None:
    """A look-alike of one rule may not set off its neighbours, apart from what it really holds."""
    allowed = {
        # 404 without a decision, healthz and refusals are quiet; these hold something else:
        "R05": {"R04"},  # role requests without their decisions
        "R06": {"R04"},
        "R11": set[str](),
    }
    played = Played(None, read(ident, "tn"))
    assert set(played.opened()) <= allowed.get(ident, set())


def test_true_positives_under_all_twelve() -> None:
    for ident in IDS:
        assert ident in Played(None, read(ident, "tp")).opened()


FIELDS = {
    "alert_id": str,
    "rule_id": str,
    "rule_name": str,
    "rule_author": str,
    "rule_license": str,
    "level": str,
    "change": str,
    "late": bool,
    "group": list,
    "entities": dict,
    "first_time": int,
    "last_time": int,
    "evidence_uids": list,
    "logged_time": int,
    "detect_time": int,
    "attack": list,
    "attack_version": str,
}

# What each alert names (SPEC 10.9, 11.3): who can be contained, or which thing is broken.
NAMED: dict[str, dict[str, list[str]]] = {
    "R01": {"actor": ["u-t2-clerk"]},
    "R02": {"actor": ["u-t1-clerk"]},
    "R03": {"actor": ["u-t1-dual"], "object": ["6f1c0e1e-3c1b-4f0a-9d2e-0b9b6b0e0001"]},
    "R04": {"route": ["GET /v1/invoices/{id}"]},
    "R05": {"actor": ["u-t1-clerk"], "route": ["PUT /v1/users/{id}/roles"]},
    "R06": {"actor": ["u-t1-clerk"]},
    "R07": {"actor": ["u-t1-clerk"]},
    "R08": {"session": ["068213e1bd3f"]},
    "R09": {"source": ["api"]},
    "R10": {"source": ["api"]},
    "R11": {"object": ["u-t1-clerk"]},
    "R12": {"session": ["a1a1a1a1a1a1"]},
}


@pytest.mark.parametrize("ident", IDS)
def test_t4_19_alert_records(ident: str) -> None:
    lines = read(ident, "tp")
    played = Played(ident, lines)
    rule = load_file(RULES / f"{ident}.yml")
    uids = {x.uid for x in lines if not isinstance(x, Tick)}
    assert played.alerts
    for alert in played.alerts:
        for name, kind in FIELDS.items():
            assert isinstance(alert[name], kind), name
        assert alert["rule_author"] == "Attack-to-Alert"
        assert alert["rule_license"] == "MIT"
        assert alert["rule_id"] == ident
        assert alert["alert_id"].startswith(f"{ident}-")
        assert len(alert["alert_id"]) == len("R01-000001")
        assert alert["rule_name"] == rule.name
        assert alert["attack_version"] == "20.1"
        assert alert["change"] in ("OPEN", "UPDATE", "MERGE", "CLOSED", "RETRACT")
        assert alert["first_time"] <= alert["last_time"]
        assert set(alert["evidence_uids"]) <= uids
        assert len(alert["evidence_uids"]) <= 50
        assert alert["evidence_uids"] or ident == "R10"
        assert set(alert["entities"]) <= {
            "actor",
            "session",
            "source_address",
            "object",
            "route",
            "source",
        }
    first = played.alerts[0]
    assert first["change"] == "OPEN"
    assert first["alert_id"] == f"{ident}-000001"
    for what, names in NAMED[ident].items():
        assert first["entities"].get(what) == names, what
    expected = {"R04": [], "R11": [], "R03": ["T1565.001", "T1657"], "R09": ["T1070", "T1685"]}
    if ident in expected:
        assert first["attack"] == expected[ident]


def test_evidence_is_earliest_first_and_at_most_50() -> None:
    import json

    from engine.oracle import Event

    line = read("R01", "tp")[0]
    assert isinstance(line, Event)
    many: list[Line] = []
    for n in range(80):
        fields = json.loads(json.dumps(dict(line.fields)))
        at = line.time + n * 500
        fields |= {"uid": f"{n:032x}", "sequence": n + 1, "time": at, "logged_time": at}
        many.append(Event(fields["uid"], "api", at, at, fields))
    played = Played("R01", many)
    last = played.alerts[-1]
    assert last["evidence_uids"] == [f"{n:032x}" for n in range(50)]


def test_names_of_the_control_rules_are_not_people() -> None:
    """SPEC 11.4: an alert of R04, R09 or R10 names nobody."""
    for ident in ("R04", "R09", "R10"):
        for alert in Played(ident, read(ident, "tp")).alerts:
            assert "actor" not in alert["entities"]
            assert "session" not in alert["entities"]
