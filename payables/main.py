"""Serves the API: `python -m payables.boot payables.main`."""

from __future__ import annotations

import uvicorn

from payables import config
from payables.app import create_app
from payables.heartbeat import Heartbeat, table_writer


def main() -> None:
    deps = config.deps()
    heartbeat = Heartbeat(table_writer(deps.door_pool))
    heartbeat.start()
    try:
        uvicorn.run(
            create_app(deps),
            host="0.0.0.0",  # noqa: S104 - inside the container; compose decides what is published
            port=8000,
            proxy_headers=False,
            server_header=False,
            access_log=False,  # it would hold paths and queries
            log_level="warning",
            lifespan="off",
            timeout_graceful_shutdown=3,
        )
    finally:
        heartbeat.stop()


if __name__ == "__main__":
    main()
