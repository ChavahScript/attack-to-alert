"""Engines by others on our streams: RSigma (pinned binary) and pySigma's SQLite backend.

Both get whole batches: the streams of a batch lie one after another in time, each with group names
of its own, so one process answers for all of them.
"""

from __future__ import annotations

import json
import platform
import sqlite3
import subprocess
import tomllib
from collections.abc import Iterable, Mapping, Sequence
from contextlib import closing
from datetime import UTC, datetime
from importlib.metadata import version
from pathlib import Path
from typing import Any

import yaml

from engine.oracle import Event

ROOT = Path(__file__).resolve().parents[1]
ASSETS = {("Darwin", "arm64"): "macos-arm64", ("Linux", "x86_64"): "linux-x86_64"}

Found = set[tuple[str, int]]  # group and time of an alert


def rsigma_archive() -> dict[str, Any]:
    """The entry of SOURCES.toml for this machine."""
    asset = ASSETS.get((platform.system(), platform.machine()), "-")
    sources = tomllib.loads((ROOT / "SOURCES.toml").read_text(encoding="utf-8"))["source"]
    for source in sources:
        if source["name"].startswith("RSigma") and source["path"].endswith(f"{asset}.tar.gz"):
            return dict(source)
    raise LookupError(f"no RSigma is pinned for {platform.system()} {platform.machine()}")


def rsigma_binary() -> Path:
    folder = ROOT / rsigma_archive()["path"].removesuffix(".tar.gz")
    return folder / "rsigma"


def rsigma_lines(rules: Path, events: Iterable[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """What RSigma prints for these events, in their order, as one object per alert."""
    command = [str(rsigma_binary()), "-q", "engine", "eval", "-r", str(rules)]
    command += ["--timestamp-field", "time", "--input-format", "json", "--output-format", "ndjson"]
    command += ["--correlation-event-mode", "refs", "--max-correlation-events", "100000"]
    text = "".join(json.dumps(e) + "\n" for e in events)
    done = subprocess.run(command, input=text, capture_output=True, text=True, check=True)
    return [json.loads(line) for line in done.stdout.splitlines()]


def rsigma_points(rule_text: str, events: Sequence[Event], folder: Path) -> Found:
    """(group, time of the newest event of the alert) for each alert of a correlation rule."""
    path = folder / "rule.yml"
    path.write_text(rule_text, encoding="utf-8")
    out: Found = set()
    for alert in rsigma_lines(path, (e.fields for e in events)):
        if "group_key" in alert:
            newest = max(ref["timestamp"] for ref in alert["event_refs"])
            out.add((alert["group_key"][0][1], newest * 1000))
    return out


def pysigma_versions() -> str:
    return f"pySigma {version('pysigma')}, SQLite backend {version('pysigma-backend-sqlite')}"


def pysigma_points(rule_text: str, events: Sequence[Event]) -> Found:
    from sigma.backends.sqlite import sqliteBackend
    from sigma.collection import SigmaCollection

    rules = SigmaCollection.from_dicts(list(yaml.safe_load_all(rule_text)))
    queries = sqliteBackend().convert(rules)
    columns = ("uid", "activity_name", "actor_uid", "client")
    with closing(sqlite3.connect(":memory:")) as db:
        db.execute(f"CREATE TABLE logs (timestamp TEXT, {', '.join(columns)})")
        rows = [(iso(e.time), *(e.fields.get(c) for c in columns)) for e in events]
        db.executemany("INSERT INTO logs VALUES (?, ?, ?, ?, ?)", rows)
        out: Found = set()
        for query in queries:
            cursor = db.execute(query)
            names = [d[0] for d in cursor.description]
            for row in cursor:
                alert = dict(zip(names, row, strict=True))
                (group,) = json.loads(alert["group_keys"]).values()
                out.add((group, round(alert["window_end"] * 1000)))
    return out


def iso(ms: int) -> str:
    return datetime.fromtimestamp(ms / 1000, UTC).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
