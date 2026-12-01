"""A pytest plugin for patched trees: no Python socket may bind, listen or connect (SPEC 4.1, 8.3).

`python -m pytest -p tools.no_listen`. The database is reached through libpq, which makes its own
socket; the API is called in process. A test that needs a Python socket fails.
"""

from __future__ import annotations

import socket
import sys
from typing import Any

BLOCKED = frozenset({"socket.bind", "socket.connect", "socket.getaddrinfo", "socket.sendto"})


class ListenRefused(RuntimeError):
    """A patched tree tried to use the network."""


def _hook(event: str, _: tuple[Any, ...]) -> None:
    if event in BLOCKED:
        raise ListenRefused(event)


def _listen(*_: Any) -> None:
    raise ListenRefused("socket.listen")


def pytest_configure() -> None:
    sys.addaudithook(_hook)
    socket.socket.listen = _listen  # type: ignore[method-assign]
