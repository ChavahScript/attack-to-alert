# Score (SPEC 11.3 to 11.5). Pure: no clock, no files. Times in records are milliseconds.
from collections.abc import Iterable, Mapping, Sequence
from math import ceil, comb, exp, inf, sqrt
from typing import Any

Record = Mapping[str, Any]
Z = 1.959964
LEVELS = ("informational", "low", "medium", "high", "critical")
AFTER_END = 600_000
PER_DAY = 2
# Control rules and the entities in which they name the broken thing.
CONTROL: Mapping[str, tuple[str, ...]] = {
    "R04": ("route", "group"),
    "R09": ("source", "object"),
    "R10": ("source", "group"),
    "R11": ("object", "user", "group"),
}


def wilson(k: int, n: int) -> tuple[float, float] | None:
    """95 percent interval in percent, one decimal."""
    if n == 0:
        return None
    if not 0 <= k <= n:
        raise ValueError("k of n")
    p, zz = k / n, Z * Z
    middle = p + zz / (2 * n)
    half = Z * sqrt(p * (1 - p) / n + zz / (4 * n * n))
    low, high = (middle - half) / (1 + zz / n), (middle + half) / (1 + zz / n)
    return round(100 * max(low, 0.0), 1), round(100 * min(high, 1.0), 1)


def percentile(values: Sequence[float], q: int) -> float:
    """Nearest rank, q in percent. A miss is `inf` and stays in."""
    if not values or not 0 < q <= 100:
        raise ValueError("a percentile needs values and 0 < q <= 100")
    return sorted(values)[ceil(q * len(values) / 100) - 1]


def poisson_upper(k: int, days: float) -> float:
    """One-sided 95 percent upper bound per day: the mean at which k or fewer has 5 percent."""
    low, high = 0.0, k + 10.0 * sqrt(k + 1)
    for _ in range(100):
        mean = (low + high) / 2
        term = total = exp(-mean)
        for i in range(1, k + 1):
            term *= mean / i
            total += term
        low, high = (mean, high) if total > 0.05 else (low, mean)
    return low / days


def mcnemar_exact(b: int, c: int) -> float:
    """Two-sided exact p of b against c discordant pairs."""
    n = b + c
    return min(1.0, 2 * sum(comb(n, i) for i in range(min(b, c) + 1)) / 2**n)


def hit(alert: Record, truth: Record) -> str:
    """`hit`, `late`, `false` or `nothing` for one alert, by its OPEN (SPEC 11.3)."""
    if LEVELS.index(alert["level"]) < LEVELS.index("medium"):
        return "nothing"
    control = alert["rule_id"] in CONTROL
    right = _names_thing(alert, truth) if control else _names_attacker(alert, truth)
    if not right or alert["detect_time"] < start(alert, truth):
        return "false"
    return "late" if alert["detect_time"] > truth["t_end"] + AFTER_END else "hit"


def start(alert: Record, truth: Record) -> int:
    """From when an alert may be right, and from when its seconds are counted."""
    return int(truth["t_off"] if alert["rule_id"] in CONTROL else truth["t_first"])


def first_hit(alerts: Iterable[Record], truth: Record) -> Record | None:
    opened = [a for a in alerts if a["change"] == "OPEN" and hit(a, truth) == "hit"]
    return min(opened, key=lambda a: (a["detect_time"], a["alert_id"]), default=None)


def _names_thing(alert: Record, truth: Record) -> bool:
    places = {**alert["entities"], "group": alert.get("group")}
    named = {v for key in CONTROL[alert["rule_id"]] for v in _values(places.get(key))}
    return not named.isdisjoint(truth["switched_off"]["names"])


def _names_attacker(alert: Record, truth: Record) -> bool:
    names, who = alert["entities"], truth["entities"]
    keys = ("actor", "session") if _any(names, ("actor", "session")) else ("source_address",)
    by = any(not _values(names.get(k)).isdisjoint(_values(who.get(k))) for k in keys)
    return by and not set(alert["evidence_uids"]).isdisjoint(truth["event_uids"])


def _any(names: Record, keys: Iterable[str]) -> bool:
    return any(_values(names.get(k)) for k in keys)


def _values(value: object) -> set[str]:
    items = value if isinstance(value, list | tuple | set | frozenset) else [value]
    return {v for v in items if isinstance(v, str) and v}


def pair(off_runs: Iterable[Record], twin_runs: Iterable[Record]) -> list[dict[str, Any]]:
    """One line per (row, build), with its twins on `main` (SPEC 11.4)."""
    twins = {(t["scenario"], t["seed"]): t for t in twin_runs}
    rows: dict[tuple[str, str], list[Record]] = {}
    for run in off_runs:
        rows.setdefault((run["row"], run["build"]), []).append(run)
    return [_row(runs, twins) for _, runs in sorted(rows.items())]


def _row(runs: list[Record], twins: Mapping[tuple[str, int], Record]) -> dict[str, Any]:
    reasons = []
    for run in sorted(runs, key=lambda r: r["seed"]):
        if run["outcome"] == "failed":
            reasons.append(f"seed {run['seed']}: the attack did not run as planned")
        twin = twins.get((run["scenario"], run["seed"]))
        reasons += [f"seed {run['seed']}: {r}" for r in _twin_faults(run, twin)]
    worked = sum(r["outcome"] == "worked" for r in runs)
    layers = sorted({r["blocked_by"] for r in runs if r["outcome"] == "blocked"})
    attack = "worked" if worked else f"blocked by {' and '.join(layers)}" if layers else "n/a"
    alerts = [inf if r["alert_s"] is None else r["alert_s"] for r in runs]
    contains = [inf if r["contain_s"] is None else r["contain_s"] for r in runs]
    return {
        "row": runs[0]["row"], "build": runs[0]["build"], "n": len(runs),
        "attack": attack, "worked": worked,
        "tenants": max(r["tenants"] for r in runs), "rows": max(r["rows"] for r in runs),
        "alerts": sum(a < inf for a in alerts), "alert_s": percentile(alerts, 50),
        "rules": sorted({r["rule"] for r in runs if r["rule"]}),
        "wrong_alerts": sum(r["wrong_alerts"] for r in runs),
        "contain_s": percentile(contains, 50),
        "twin": "VOID" if reasons else "clean", "reasons": reasons,
    }  # fmt: skip


def _twin_faults(run: Record, twin: Record | None) -> list[str]:
    if twin is None:
        return ["the twin is missing"]
    found = [] if twin["outcome"] in ("blocked", None) else [f"the twin {twin['outcome']}"]
    if twin["wrong_alerts"]:
        found.append("a wrong alert opened in the twin")
    # None: no control was checked in these runs (an Attack table before M6).
    if not _passing(twin["evidence"], run["control"]):
        found.append("the evidence of the twin is not PASSING")
    return found


def _passing(evidence: Record | None, control: str) -> bool:
    if evidence is None:
        return True
    wanted = [control] if control != "none" else sorted(evidence)  # the pair has two controls
    return all((evidence.get(c) or {}).get("status") == "PASSING" for c in wanted)


def budget(
    alerts: Iterable[Record], days: float, hits: frozenset[str] = frozenset()
) -> tuple[int, float, bool]:
    """Final episodes of level medium or higher that are not hits: count, per day, within 2."""
    records = list(alerts)
    final = {a["alert_id"]: a for a in records}  # the last record of each
    gone = {a["merged"] for a in records if a["merged"]}
    gone |= {i for i, a in final.items() if a["change"] == "RETRACT" and not a["evidence_uids"]}
    medium = LEVELS.index("medium")
    counted = [
        i for i, a in final.items()
        if i not in gone and i not in hits and LEVELS.index(a["level"]) >= medium
    ]  # fmt: skip
    return len(counted), len(counted) / days, len(counted) / days <= PER_DAY
