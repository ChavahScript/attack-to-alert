"""The application: middleware, answers and the list of routes (SPEC 5.5 to 5.8, 9.2)."""

from __future__ import annotations

import json
import logging
import traceback
import uuid
from collections.abc import Awaitable, Callable, MutableMapping
from typing import Any

from anyio import to_thread
from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.routing import APIRoute
from starlette.exceptions import HTTPException
from starlette.routing import Match

from payables.door import (
    UNAUTHENTICATED,
    Answer,
    Call,
    Deps,
    Refused,
    authenticate,
    user_agent_uid,
)
from payables.routes import all_routers, router

MAX_BODY = 64 * 1024
_LONGEST_ID = 100

Scope = MutableMapping[str, Any]
Message = MutableMapping[str, Any]
Receive = Callable[[], Awaitable[Message]]
Send = Callable[[Message], Awaitable[None]]
ASGIApp = Callable[[Scope, Receive, Send], Awaitable[None]]

PROTECTED = frozenset(
    (method, route.path)
    for route in router.routes
    if isinstance(route, APIRoute)
    for method in route.methods or ()
)


def create_app(deps: Deps) -> FastAPI:
    app = FastAPI(
        title="payables",
        version="1",
        openapi_url=None,
        docs_url=None,
        redoc_url=None,
        redirect_slashes=False,
    )
    # Flat, so that `app.routes` is the inventory: one entry for each route and no other path.
    app.router.routes[:] = [route for part in all_routers(deps) for route in part.routes]
    templates = [route for route in app.routes if isinstance(route, APIRoute)]
    app.add_exception_handler(Refused, _refused)
    app.add_exception_handler(Answer, _refused)
    app.add_exception_handler(RequestValidationError, _invalid)
    app.add_exception_handler(HTTPException, _http_error)
    app.add_middleware(Door, deps=deps, templates=templates)
    return app


def error_body(code: str, request_id: str) -> dict[str, str]:
    return {"error": code, "request_id": request_id}


def _error(request: Request, status: int, code: str) -> JSONResponse:
    return JSONResponse(error_body(code, request.scope["a2a.call"].request_id), status_code=status)


async def _refused(request: Request, error: Exception) -> JSONResponse:
    assert isinstance(error, Refused | Answer)
    return _error(request, error.status, error.code)


async def _invalid(request: Request, _: Exception) -> JSONResponse:
    return _error(request, 422, "invalid")


async def _http_error(request: Request, error: Exception) -> JSONResponse:
    assert isinstance(error, HTTPException)
    if error.status_code == 400:  # a body that could not be parsed
        return _error(request, 422, "invalid")
    code = "not_found" if error.status_code == 404 else "method_not_allowed"
    return _error(request, error.status_code, code)


class Door:
    """Outermost part of every request: id, token step, body limit, `http.request`, errors.

    The answer is held back until `http.request` is written; if that fails, it is 500.
    """

    def __init__(self, app: ASGIApp, deps: Deps, templates: list[APIRoute]) -> None:
        self._app = app
        self._deps = deps
        self._templates = templates

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self._app(scope, receive, send)
            return
        call = self._call(scope)
        scope["a2a.call"] = call
        template, object_id = self._match(scope)
        route = f"{scope['method']} {template}" if template else ""
        protected = (scope["method"], template) in PROTECTED
        try:
            answer = await self._answer(scope, receive, call, protected)
            self._log(call, route, answer.status)
            await to_thread.run_sync(self._record, call, route, protected, object_id, answer.status)
        except Exception as error:
            self._crash(call, route, error)
            answer = _plain(500, "internal", call)
            await self._record_crash(call, route, protected, object_id)
        await answer.send(send, call.request_id)

    def _call(self, scope: Scope) -> Call:
        agent = _headers(scope, b"user-agent")
        peer = scope.get("client")
        return Call(
            deps=self._deps,
            request_id=f"req-{uuid.uuid4().hex}",
            src_ip=peer[0] if peer else "",
            client=user_agent_uid(self._deps, agent[0] if agent else None),
        )

    def _match(self, scope: Scope) -> tuple[str, str]:
        for route in self._templates:
            match, child = route.matches(scope)
            if match is Match.FULL:
                object_id = str(child.get("path_params", {}).get("id", ""))
                return route.path, object_id[:_LONGEST_ID]
        return "", ""

    async def _answer(self, scope: Scope, receive: Receive, call: Call, protected: bool) -> _Held:
        await to_thread.run_sync(authenticate, call, _headers(scope, b"authorization"))
        if protected and call.caller is None:
            return _plain(*UNAUTHENTICATED, call)
        body = await _read(receive)
        if body is None:
            return _plain(422, "invalid", call)
        held = _Held()
        await self._app(scope, _replay(body, receive), held.take)
        return held

    def _record(self, call: Call, route: str, protected: bool, object_id: str, status: int) -> None:
        event = call.event(
            "http.request",
            status="Success" if status < 400 else "Failure",
            status_code=str(status),
            resource_uid=object_id.replace("\x00", ""),
            count=call.count if status < 400 else 0,
            unmapped={"protected": protected, "route": route},
        )
        event["time"] = max(event["time"], call.last_time)
        with call.door_transaction() as tx:
            tx.append(event)

    async def _record_crash(self, call: Call, route: str, protected: bool, object_id: str) -> None:
        try:
            await to_thread.run_sync(self._record, call, route, protected, object_id, 500)
        except Exception as error:
            self._crash(call, route, error)

    def _log(self, call: Call, route: str, status: int) -> None:
        # Never a path, a query, a header, a body or a reason: they hold what callers sent.
        if status >= 400:
            self._deps.log.info(
                "refused request=%s route=%s status=%d", call.request_id, route, status
            )
        else:
            self._deps.log.info(
                "answered request=%s route=%s status=%d", call.request_id, route, status
            )

    def _crash(self, call: Call, route: str, error: Exception) -> None:
        # The message of a database error repeats the values it was given, so only places are kept.
        frames = traceback.extract_tb(error.__traceback__)
        where = " < ".join(f"{f.name}:{f.lineno}" for f in reversed(frames))
        self._deps.log.error(
            "crashed request=%s route=%s error=%s at=%s",
            call.request_id,
            route,
            type(error).__name__,
            where,
        )


class _Held:
    """An answer that has not been sent yet."""

    def __init__(self) -> None:
        self.status = 500
        self._headers: list[tuple[bytes, bytes]] = []
        self._body = b""

    async def take(self, message: Message) -> None:
        if message["type"] == "http.response.start":
            self.status = message["status"]
            self._headers = list(message.get("headers", []))
        elif message["type"] == "http.response.body":
            self._body += message.get("body", b"")

    async def send(self, send: Send, request_id: str) -> None:
        headers = [*self._headers, (b"x-request-id", request_id.encode("ascii"))]
        await send({"type": "http.response.start", "status": self.status, "headers": headers})
        await send({"type": "http.response.body", "body": self._body})


def _plain(status: int, code: str, call: Call) -> _Held:
    held = _Held()
    held.status = status
    held._body = json.dumps(error_body(code, call.request_id), separators=(",", ":")).encode()
    held._headers = [
        (b"content-length", str(len(held._body)).encode()),
        (b"content-type", b"application/json"),
    ]
    return held


def _headers(scope: Scope, name: bytes) -> list[str]:
    return [value.decode("latin-1") for key, value in scope["headers"] if key == name]


async def _read(receive: Receive) -> bytes | None:
    """The body, or None if it is larger than allowed."""
    body = b""
    while True:
        message = await receive()
        if message["type"] != "http.request":
            return body
        body += message.get("body", b"")
        if len(body) > MAX_BODY:
            return None
        if not message.get("more_body", False):
            return body


def _replay(body: bytes, receive: Receive) -> Receive:
    sent = False

    async def replay() -> Message:
        nonlocal sent
        if sent:
            return await receive()
        sent = True
        return {"type": "http.request", "body": body, "more_body": False}

    return replay


def app_logger(folder: str | None) -> logging.Logger:
    """The application log: one file in the log folder, nothing but what `Door` writes."""
    log = logging.getLogger("payables")
    log.setLevel(logging.INFO)
    log.propagate = False
    if folder and not log.handlers:
        handler = logging.FileHandler(f"{folder}/api.log", encoding="utf-8")
        handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
        log.addHandler(handler)
    return log
