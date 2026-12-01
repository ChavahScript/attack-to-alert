"""Checking a stored chain (SPEC 9.3, 9.4). Pure: rows and anchors are passed in.

What a chain with an outside anchor still cannot show: a false event written by the application
itself, events never written, and changes to events that were neither read nor anchored yet.
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from typing import Any

from payables.events import GENESIS, canonical, chain_hash

GAP, BROKEN, TRUNCATED = "collector.gap", "chain.broken", "chain.truncated"


@dataclass(frozen=True)
class Stored:
    """One event as a source stored it: `text` are the bytes that were hashed."""

    sequence: int
    text: bytes
    prev_hash: str
    hash: str


@dataclass(frozen=True)
class Point:
    """A sequence number and the chain's hash there: an anchor, the last event read, or a head."""

    sequence: int
    hash: str


START = Point(0, GENESIS.hex())


@dataclass(frozen=True)
class Finding:
    kind: str
    sequence: int


def recompute(previous: str, text: bytes) -> str:
    try:
        before = bytes.fromhex(previous)
    except ValueError:
        return ""
    return chain_hash(before, text).hex()


def parse(row: Stored) -> dict[str, Any] | None:
    """The event, or None if the bytes are not the canonical form of an event of this number."""
    try:
        event = json.loads(row.text)
        same = canonical(event) == row.text
    except (ValueError, TypeError, RecursionError):
        return None
    if not same or not isinstance(event, dict) or event.get("sequence") != row.sequence:
        return None
    return event


def intact(row: Stored, previous: str | None) -> bool:
    """Whether this row continues the chain. `previous` is None when the one before is not known."""
    linked = previous is None or row.prev_hash == previous
    return linked and recompute(row.prev_hash, row.text) == row.hash and parse(row) is not None


def walk(
    rows: Iterable[Stored], anchors: Sequence[Point] = (), head: Point | None = None
) -> list[Finding]:
    """Every fault of a stored chain, from its first event, compared with points kept elsewhere.

    Without anchors a tail that was cut off together with a rewritten head is not found: what is
    left is a whole chain.
    """
    found: list[Finding] = []
    hashes = {0: START.hash}
    last, previous = 0, START.hash
    for row in sorted(rows, key=lambda r: r.sequence):
        if row.sequence != last + 1:
            # Two events with one number, or a number that is gone.
            found.append(Finding(BROKEN, min(last + 1, row.sequence)))
            if row.sequence <= last:
                continue
        elif not intact(row, previous):
            found.append(Finding(BROKEN, row.sequence))
        last, previous = row.sequence, row.hash
        hashes[row.sequence] = row.hash
    for point in (*anchors, *([head] if head else [])):
        if point.sequence > last:
            found.append(Finding(TRUNCATED, last + 1))
        elif hashes.get(point.sequence) != point.hash:
            found.append(Finding(BROKEN, point.sequence))
    if head is not None and head.sequence < last:
        found.append(Finding(BROKEN, head.sequence + 1))
    return list(dict.fromkeys(found))


@dataclass(frozen=True)
class Batch:
    """What a read of new rows gave: the rows to ship, the new position, the faults."""

    rows: list[Stored]
    position: Point
    findings: list[Finding]


def advance(position: Point, rows: Sequence[Stored]) -> Batch:
    """Continue after `position` with the rows from that number on, in order of their number.

    A row is always shipped, also when the chain is broken there: an alert needs its events.
    """
    found: list[Finding] = []
    if position.sequence > 0:
        first = rows[0] if rows else None
        if first is None:
            return Batch([], position, [Finding(TRUNCATED, position.sequence)])
        if first.sequence != position.sequence or first.hash != position.hash:
            found.append(Finding(BROKEN, position.sequence))
    fresh = [r for r in rows if r.sequence > position.sequence]
    previous: str | None = position.hash
    last = position.sequence
    for row in fresh:
        if row.sequence > last + 1:
            found.append(Finding(GAP, last + 1))
            previous = None
        elif row.sequence == last:
            found.append(Finding(BROKEN, row.sequence))
        if not intact(row, previous):
            found.append(Finding(BROKEN, row.sequence))
        last, previous = row.sequence, row.hash
    if not fresh:
        return Batch([], position, found)
    return Batch(fresh, Point(last, fresh[-1].hash), found)
