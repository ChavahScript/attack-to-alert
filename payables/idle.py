"""A container that only waits: `harness` and `witness` are driven by `docker compose exec`."""

import threading

if __name__ == "__main__":
    threading.Event().wait()
