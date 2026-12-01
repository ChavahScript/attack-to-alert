"""Where stored events come from: the audit table of `api`, the spool files of the others."""

from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any, Protocol

import psycopg
from psycopg import Connection

from collector.chain import Stored
from payables.events import canonical


class Source(Protocol):
    def rows(self, start: int) -> list[Stored]:
        """Stored rows whose number is `start` or larger, in order. Raises `Unreachable`."""
        ...


class Unreachable(Exception):
    """The source cannot be read now. Nothing is concluded from that; R10 sees the silence."""


class TableSource:
    def __init__(self, dsn: str) -> None:
        self._dsn = dsn
        self._conn: Connection[Any] | None = None

    def rows(self, start: int) -> list[Stored]:
        try:
            if self._conn is None or self._conn.closed:
                self._conn = psycopg.connect(
                    self._dsn,
                    autocommit=True,
                    connect_timeout=3,
                    options="-c statement_timeout=20000",
                )
            found = self._conn.execute(
                "SELECT sequence, event::text, prev_hash, hash FROM audit_event"
                " WHERE sequence >= %s ORDER BY sequence",
                (start,),
            ).fetchall()
        except psycopg.Error as error:
            if self._conn is not None:
                self._conn.close()
            raise Unreachable(type(error).__name__) from None
        return [Stored(n, text.encode("utf-8"), before, here) for n, text, before, here in found]

    def close(self) -> None:
        if self._conn is not None:
            self._conn.close()


class SpoolSource:
    def __init__(self, path: Path) -> None:
        self._path = path

    def rows(self, start: int) -> list[Stored]:
        try:
            data = self._path.read_bytes()
        except FileNotFoundError:
            return []
        except OSError as error:
            raise Unreachable(type(error).__name__) from None
        return [row for row in _parse(data) if row.sequence >= start]


def _parse(data: bytes) -> Iterator[Stored]:
    """Complete lines only: the last one may still be in the writer's hands.

    A line that is not a record keeps its place as a row that no chain check accepts.
    """
    for number, line in enumerate(data[: data.rfind(b"\n") + 1].splitlines(), start=1):
        try:
            record = json.loads(line)
            event = record["event"]
            yield Stored(
                int(event["sequence"]),
                canonical(event),
                str(record["prev_hash"]),
                str(record["hash"]),
            )
        except (ValueError, KeyError, TypeError, RecursionError):
            yield Stored(number, line, "", "")
