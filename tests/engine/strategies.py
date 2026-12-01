"""Random rules and streams for the properties of SPEC 10.6. Small numbers, so that ties, exact
window lengths, joins of episodes and events without a key are common and not rare."""

from __future__ import annotations

from dataclasses import dataclass, replace

from hypothesis import strategies as st

from evalkit.streams import ABSENT, COUNTED, STEPS, UNRELATED, rule_text
from tests.engine.cases import Arrival

MONOTONE = ("single", "event_count", "value_count", "temporal_ordered")
ABSENCE = ("absent_before", "absent_after")


@dataclass(frozen=True)
class Draw:
    kind: str
    window: int
    threshold: int
    steps: int
    report: bool
    alias: bool
    service: str | None

    @property
    def text(self) -> str:
        group_by = ["actor_uid"]
        aliases = None
        if self.alias and self.kind == "temporal_ordered":
            group_by = ["person"]
            names = [f"step_{i + 1}" for i in range(self.steps)]
            fields = dict.fromkeys(names, "actor_uid") | {"step_1": "resource_uid"}
            aliases = {"person": fields}
        report = ["unmapped.route"] if self.report and self.kind in ABSENCE else []
        return rule_text(
            self.kind,
            self.window,
            self.threshold,
            group_by=group_by,
            steps=self.steps,
            report_by=report,
            service=self.service,
            aliases=aliases,
        )

    @property
    def names(self) -> tuple[str, ...]:
        if self.kind == "temporal_ordered":
            return STEPS[: self.steps]
        return (COUNTED, ABSENT) if self.kind in ABSENCE else (COUNTED,)


def draws(*kinds: str) -> st.SearchStrategy[Draw]:
    return st.builds(
        Draw,
        st.sampled_from(kinds),
        st.integers(1, 6),
        st.integers(1, 4),
        st.integers(2, 4),
        st.booleans(),
        st.booleans(),
        st.sampled_from(["api", "api", None]),
    )


@st.composite
def streams(
    draw: st.DrawFn, rule: Draw, groups: str = "aab", longest: int = 14, latest: int = 20
) -> list[Arrival]:
    """Events in order of arrival; nothing is said about their order of time."""
    names = st.sampled_from((*rule.names, *rule.names, *rule.names, UNRELATED))
    logs = st.sampled_from(["api"] if rule.service else ["api", "respond"])
    one = st.builds(
        lambda t, name, group, other, value, log, route: Arrival(
            t,
            name,
            "" if group == "-" else group,
            value or None,
            log=log,
            more={
                "resource_uid": other,
                "correlation_uid": group,
                "unmapped": {"route": route},
            },
        ),
        st.integers(0, latest),
        names,
        st.sampled_from([*groups * 3, "-"]),
        st.sampled_from(groups),
        st.sampled_from(["x", "y", "z", "X", ""]),
        logs,
        st.sampled_from(["GET /a", "GET /b"]),
    )
    found = draw(st.lists(one, max_size=longest))
    return [replace(a, key=n) for n, a in enumerate(found)]


@st.composite
def in_time(draw: st.DrawFn, rule: Draw, lateness: int) -> list[Arrival]:
    """No event is later than allowed: each is delayed by at most the lateness."""
    stream = draw(streams(rule))
    delays = draw(st.lists(st.integers(0, lateness), min_size=len(stream), max_size=len(stream)))
    order = sorted(range(len(stream)), key=lambda i: (stream[i].t + delays[i], i))
    return [stream[i] for i in order]


@st.composite
def cases_in_time(draw: st.DrawFn, *kinds: str) -> tuple[Draw, int, list[Arrival]]:
    rule = draw(draws(*kinds))
    lateness = draw(st.integers(0, 8))
    return rule, lateness, draw(in_time(rule, lateness))


@st.composite
def cases_in_any_order(draw: st.DrawFn, *kinds: str) -> tuple[Draw, int, list[Arrival]]:
    rule = draw(draws(*kinds))
    return rule, draw(st.integers(0, 8)), draw(streams(rule))
