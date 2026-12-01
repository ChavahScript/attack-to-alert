"""Static test issuer (SPEC 6): an ES256 key made at start, public keys, tokens for seeded people.

There is no password in V1 and no sign-in: whoever is on the lab network may ask for a token of a
seeded person. It also mints tokens for `reports-api`, another API of the same company, which the
scenarios need. Nothing here is reachable from outside the lab network.
"""

from __future__ import annotations

import json
import secrets
import uuid
from collections.abc import Callable
from typing import Annotated, Any, Literal

import jwt
import uvicorn
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import PlainTextResponse, Response
from jwt.algorithms import ECAlgorithm
from pydantic import BaseModel, ConfigDict

from payables import config
from payables.challenge import challenge_answer, valid_nonce
from payables.heartbeat import Heartbeat
from payables.seed import PEOPLE
from payables.spool import Spool

LIFE = 300
SUBJECTS = frozenset(p.id for p in PEOPLE)
Audience = Literal["payables-api", "reports-api"]
Client = Literal["payables-web", "payables-cli", "reports-web"]


class Issuer:
    def __init__(self, clock: Callable[[], int], issuer: str = config.ISSUER) -> None:
        self._clock = clock  # seconds
        self._issuer = issuer
        self._keys: list[tuple[str, ec.EllipticCurvePrivateKey, int]] = []
        self.rotate()

    def rotate(self) -> None:
        """A new signing key. Old public keys are served until the last token they signed ends."""
        now = self._clock()
        if self._keys:  # it signed until now, however long ago it was made
            kid, key, _ = self._keys[-1]
            self._keys[-1] = (kid, key, now)
        self._keys = [k for k in self._keys if k[2] > now - 2 * LIFE]
        fresh = ec.generate_private_key(ec.SECP256R1())
        self._keys.append((f"k-{secrets.token_hex(4)}", fresh, now))

    def key_set(self) -> bytes:
        entries = []
        for kid, key, _ in self._keys:
            entry = ECAlgorithm.to_jwk(key.public_key(), as_dict=True)
            entries.append({**entry, "kid": kid, "use": "sig", "alg": "ES256"})
        return json.dumps({"keys": entries}).encode()

    def mint(
        self,
        sub: str,
        audience: str | list[str] = config.AUDIENCE,
        client: str = "payables-web",
        mfa: bool = False,
        life: int = LIFE,
    ) -> str:
        now = self._clock()
        claims: dict[str, Any] = {
            "iss": self._issuer,
            "aud": audience,
            "azp": client,
            "sub": sub,
            "jti": str(uuid.uuid4()),
            "iat": now,
            "exp": now + life,
        }
        if mfa:
            claims["amr"] = ["otp"]
        kid, key, _ = self._keys[-1]
        return jwt.encode(claims, key, algorithm="ES256", headers={"typ": "at+jwt", "kid": kid})


class TokenRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    sub: str
    audience: Audience | list[Audience] = "payables-api"
    client: Client = "payables-web"
    mfa: bool = False


def create_app(issuer: Issuer, lab_key: bytes | None = None) -> FastAPI:
    app = FastAPI(title="issuer", openapi_url=None, docs_url=None, redoc_url=None)

    @app.get("/jwks.json")
    def key_set() -> Response:
        return Response(issuer.key_set(), media_type="application/json")

    @app.post("/token")
    def token(body: TokenRequest) -> dict[str, Any]:
        if body.sub not in SUBJECTS:
            raise HTTPException(404, "no such person")
        audience = body.audience if isinstance(body.audience, str) else [*map(str, body.audience)]
        minted = issuer.mint(body.sub, audience, body.client, body.mfa)
        return {"access_token": minted, "token_type": "Bearer", "expires_in": LIFE}

    @app.get("/healthz")
    def healthz() -> dict[str, str]:
        return {"status": "ok"}

    if lab_key is not None:

        @app.get("/lab/challenge")
        def challenge(n: Annotated[str, Query(max_length=32)]) -> PlainTextResponse:
            if not valid_nonce(n):
                raise HTTPException(422, "invalid")
            return PlainTextResponse(challenge_answer(lab_key, n))

    return app


def main() -> None:
    spool = Spool(config.RUN / "spool" / "idp.jsonl", "idp", config.clock_ms)
    heartbeat = Heartbeat(lambda name: spool.append(name, actor_type="Service"))
    issuer = Issuer(lambda: config.clock_ms() // 1000)
    heartbeat.start()
    try:
        uvicorn.run(
            create_app(issuer, config.optional_key(config.LAB_KEY)),
            host="0.0.0.0",  # noqa: S104 - inside the container; no port is published
            port=8081,
            proxy_headers=False,
            server_header=False,
            access_log=False,
            log_level="warning",
            lifespan="off",
            timeout_graceful_shutdown=3,
        )
    finally:
        heartbeat.stop()


if __name__ == "__main__":
    main()
