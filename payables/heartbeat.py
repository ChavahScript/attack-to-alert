"""`source.start`, `heartbeat` every 10 s, `source.stop` (SPEC 9.2), for every source."""

from __future__ import annotations

import threading
from collections.abc import Callable

from payables.db import Pool
from payables.events import NO_TENANT, make_event

INTERVAL = 10.0

Write = Callable[[str], object]


class Heartbeat:
    def __init__(self, write: Write, interval: float = INTERVAL) -> None:
        self._write = write
        self._interval = interval
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True, name="heartbeat")

    def start(self) -> None:
        self._write("source.start")
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        self._thread.join(timeout=5)
        self._write("source.stop")

    def _run(self) -> None:
        while not self._stop.wait(self._interval):
            try:
                self._write("heartbeat")
            except Exception:  # noqa: S112 - a missed heartbeat is what R10 reports
                continue


def table_writer(pool: Pool) -> Write:
    """Writes lifecycle events of `api` into the audit table."""

    def write(activity_name: str) -> None:
        with pool.transaction(NO_TENANT) as tx:
            tx.append(make_event(activity_name, actor_type="Service"))

    return write
