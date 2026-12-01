"""Settings of a container, from environment variables and mounted files. Missing means refuse."""

from __future__ import annotations

import os
import time
from pathlib import Path

from psycopg.conninfo import make_conninfo

from payables.app import app_logger
from payables.db import Pool
from payables.door import Deps
from payables.tokens import KeyStore, Policy, http_fetch

ISSUER = "http://idp:8081/"
AUDIENCE = "payables-api"
CLIENTS = frozenset({"payables-web", "payables-cli"})
RUN = Path("lab/run")
LAB_KEY = RUN / "lab.key"


def clock_ms() -> int:
    return time.time_ns() // 1_000_000


def policy() -> Policy:
    return Policy(issuer=ISSUER, audience=AUDIENCE, clients=CLIENTS)


def key_file(path: Path) -> bytes:
    """A key file holds raw bytes. A short or unreadable key stops the program."""
    key = path.read_bytes()
    if len(key) < 16:
        raise ValueError(f"{path} holds a key that is too short")
    return key


def optional_key(path: Path) -> bytes | None:
    return key_file(path) if path.exists() else None


def database_dsn(role: str) -> str:
    """Connection of one role, whose password is mounted into this container only."""
    return make_conninfo(
        host=os.environ["A2A_DB_HOST"],
        port=os.environ.get("A2A_DB_PORT", "5432"),
        dbname="payables",
        user=role,
        password=(RUN / "secrets" / f"{role}.password").read_text().strip(),
    )


def deps() -> Deps:
    dsn = database_dsn("payables_app")
    return Deps(
        pool=Pool(dsn, clock_ms),
        door_pool=Pool(dsn, clock_ms),
        keys=KeyStore(http_fetch(os.environ.get("A2A_JWKS_URL", f"{ISSUER}jwks.json"))),
        policy=policy(),
        hash_key=key_file(RUN / "secrets" / "hash.key"),
        link_keys={"k1": key_file(RUN / "secrets" / "link.key")},
        link_kid="k1",
        lab_key=optional_key(LAB_KEY),
        clock=clock_ms,
        log=app_logger(str(RUN / "log")),
    )
