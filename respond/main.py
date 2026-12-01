"""The container `respond`: its heartbeat. Containment is started in it by hand (SPEC 13.1)."""

from __future__ import annotations

import threading

from payables import config
from payables.heartbeat import Heartbeat
from payables.spool import Spool


def main() -> None:
    spool = Spool(config.RUN / "spool" / "respond.jsonl", "respond", config.clock_ms)
    heartbeat = Heartbeat(lambda name: spool.append(name, actor_type="Service"))
    heartbeat.start()
    try:
        threading.Event().wait()
    finally:
        heartbeat.stop()


if __name__ == "__main__":
    main()
