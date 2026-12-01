"""The chained event file of a source that has no table: `lab/run/spool/<source>.jsonl` (SPEC 9.3).

One line is `{"event": ..., "hash": ..., "prev_hash": ...}` in canonical form. Several processes of
one container may append (the heartbeat and a containment command), so every append holds a file
lock and reads the chain's end from the file.
"""

from __future__ import annotations

import fcntl
import json
import os
import threading
from collections.abc import Callable
from pathlib import Path
from typing import IO, Any

from payables.events import GENESIS, Event, canonical, chain_hash, make_event

_TAIL = 64 * 1024


class Spool:
    def __init__(self, path: Path, log_name: str, clock: Callable[[], int]) -> None:
        self._path = path
        self._log_name = log_name
        self._clock = clock
        self._lock = threading.Lock()

    def append(self, activity_name: str, **fields: Any) -> Event:
        """Chain one event to the file and return it as stored."""
        self._path.parent.mkdir(parents=True, exist_ok=True)
        with self._lock, self._path.open("a+b") as file:
            fcntl.flock(file, fcntl.LOCK_EX)
            sequence, previous = _end(file)
            event = make_event(
                activity_name,
                log_name=self._log_name,
                sequence=sequence + 1,
                time=self._clock(),
                **fields,
            )
            digest = chain_hash(previous, canonical(event))
            line = canonical({"event": event, "hash": digest.hex(), "prev_hash": previous.hex()})
            file.write(line + b"\n")
            file.flush()
            os.fsync(file.fileno())
        return event


def _end(file: IO[bytes]) -> tuple[int, bytes]:
    """Sequence and hash of the last complete line. An unfinished last line is cut off."""
    size = file.seek(0, os.SEEK_END)
    if size == 0:
        return 0, GENESIS
    start = max(0, size - _TAIL)
    file.seek(start)
    tail = file.read()
    if not tail.endswith(b"\n"):
        keep = tail.rfind(b"\n") + 1
        if keep == 0 and start > 0:
            raise ValueError("the spool file ends in a line longer than an event may be")
        file.truncate(start + keep)
        tail = tail[:keep]
    if not tail:
        return 0, GENESIS
    last = json.loads(tail.rstrip(b"\n").rsplit(b"\n", 1)[-1])
    return last["event"]["sequence"], bytes.fromhex(last["hash"])
