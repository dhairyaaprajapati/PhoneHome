"""Demo Bank web app: a customer app, a fraud desk, and the Shared Signals push endpoint."""

from __future__ import annotations

import asyncio
import contextlib
import hmac
import logging
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import httpx
from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from starlette.datastructures import MutableHeaders
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from .bank import Bank
from .receiver import Receiver, ReceiverConfig, ReceiverError, SetError

log = logging.getLogger("demobank")
STATIC = Path(__file__).parent / "static"
COOKIE = "demobank_session"
# The pretend customer's password. The fraud desk shows it so anyone running the demo can sign in.
DEMO_PASSWORD = "demo-password"  # nosec B105
CSP = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"


class Headers:
    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        async def wrapped(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                headers["Content-Security-Policy"] = CSP
                headers["X-Content-Type-Options"] = "nosniff"
                headers["Referrer-Policy"] = "no-referrer"
                if scope.get("path", "").startswith("/api/"):
                    headers["Cache-Control"] = "no-store"
            await send(message)

        await self.app(scope, receive, wrapped)


class LoginIn(BaseModel):
    email: str = Field(min_length=3, max_length=200)
    password: str = Field(min_length=1, max_length=200)


class TransferIn(BaseModel):
    to: str = Field(min_length=1, max_length=60)
    pounds: float = Field(gt=0, le=100_000)


class ResetIn(BaseModel):
    email: str = Field(min_length=3, max_length=200)


def _device_label(request: Request) -> str:
    agent = request.headers.get("user-agent", "")
    if any(word in agent for word in ("Android", "iPhone", "Mobile")):
        return "Phone"
    if "python-httpx" in agent or "testclient" in agent:
        return "Phone (simulated)"
    return "Laptop"


def create_app(
    config: ReceiverConfig | None, email: str = "dhairya@example.com", password: str = DEMO_PASSWORD,
    transport: httpx.AsyncBaseTransport | None = None, auto_connect: bool = True,
) -> FastAPI:
    bank = Bank(email, password)
    receiver = Receiver(config, bank, transport)

    async def keep_trying_to_connect() -> None:
        delay = 1.0
        while receiver.verified_at is None:
            try:
                await receiver.connect()
                return
            except ReceiverError as exc:
                log.warning("couldn't connect to PhoneHome yet: %s", exc)
            await asyncio.sleep(delay)
            delay = min(delay * 2, 15.0)

    @contextlib.asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        task = asyncio.create_task(keep_trying_to_connect()) if config and auto_connect else None
        try:
            yield
        finally:
            if task:
                task.cancel()
            await receiver.stop()

    app = FastAPI(title="Demo Bank", lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
    app.state.bank, app.state.receiver = bank, receiver
    app.add_middleware(Headers)

    def customer_or_401(request: Request):  # noqa: ANN202
        customer, revoked = bank.session(request.cookies.get(COOKIE))
        if customer is None:
            raise HTTPException(401, detail={"revoked": bool(revoked), "reason": revoked or ""})
        return customer

    # -- Shared Signals push endpoint (RFC 8935) -----------------------------------

    @app.post("/ssf/events", response_model=None)
    async def ssf_events(request: Request) -> Response:
        expected = f"Bearer {receiver.push_secret}"
        if not hmac.compare_digest(request.headers.get("authorization", "").encode(), expected.encode()):
            return JSONResponse(status_code=401, content={"err": "authentication_failed", "description": "Wrong or missing credentials"})
        if not request.headers.get("content-type", "").startswith("application/secevent+jwt"):
            return JSONResponse(status_code=400, content={"err": "invalid_request", "description": "Expected application/secevent+jwt"})
        body = await request.body()
        if len(body) > 64 * 1024:
            return JSONResponse(status_code=400, content={"err": "invalid_request", "description": "Too large"})
        try:
            await receiver.receive(body.decode("ascii", "replace"))
        except SetError as exc:
            log.warning("rejected a SET: %s %s", exc.err, exc.description)
            return JSONResponse(status_code=exc.status, content={"err": exc.err, "description": exc.description})
        return Response(status_code=202)

    # -- customer app ----------------------------------------------------------------

    @app.post("/api/login")
    async def login(body: LoginIn, request: Request, response: Response) -> dict[str, Any]:
        token, error = bank.login(body.email, body.password, _device_label(request))
        if token is None:
            raise HTTPException(403, error)
        response.set_cookie(COOKIE, token, httponly=True, samesite="strict", secure=request.url.scheme == "https", path="/")
        return {"ok": True}

    @app.post("/api/logout")
    async def logout(request: Request, response: Response) -> dict[str, Any]:
        bank.logout(request.cookies.get(COOKIE))
        response.delete_cookie(COOKIE, path="/")
        return {"ok": True}

    @app.get("/api/account")
    async def account(request: Request) -> dict[str, Any]:
        return bank.account_view(customer_or_401(request))

    @app.post("/api/transfer")
    async def transfer(body: TransferIn, request: Request) -> dict[str, Any]:
        customer = customer_or_401(request)
        error = bank.transfer(customer, body.to.strip(), int(round(body.pounds * 100)))
        if error:
            raise HTTPException(403, error)
        return bank.account_view(customer)

    @app.post("/api/card/unfreeze")
    async def unfreeze(request: Request) -> dict[str, Any]:
        customer = customer_or_401(request)
        error = bank.unfreeze_card(customer)
        if error:
            raise HTTPException(403, error)
        return bank.account_view(customer)

    @app.post("/api/reset-password")
    async def reset_password(body: ResetIn) -> dict[str, Any]:
        ok, message = bank.sms_reset(body.email)
        return {"ok": ok, "message": message}

    @app.get("/api/events")
    async def events() -> StreamingResponse:
        queue: asyncio.Queue[str] = asyncio.Queue(maxsize=50)
        bank.listeners.add(queue)

        async def stream() -> AsyncIterator[bytes]:
            try:
                yield b"retry: 2000\n\n"
                while True:
                    try:
                        await asyncio.wait_for(queue.get(), timeout=15)
                        yield b"data: changed\n\n"
                    except asyncio.TimeoutError:
                        yield b": keep-alive\n\n"
            finally:
                bank.listeners.discard(queue)

        return StreamingResponse(stream(), media_type="text/event-stream", headers={"X-Accel-Buffering": "no"})

    # -- fraud desk --------------------------------------------------------------------

    demo_password = password if password == DEMO_PASSWORD else None  # never show a password someone chose themselves

    @app.get("/api/desk")
    async def desk() -> dict[str, Any]:
        return {**bank.desk_view(), "demo_password": demo_password, "receiver": receiver.view()}

    @app.post("/api/desk/connect")
    async def connect() -> dict[str, Any]:
        try:
            await receiver.connect()
        except ReceiverError as exc:
            raise HTTPException(502, str(exc)) from None
        return receiver.view()

    @app.post("/api/desk/reset")
    async def reset() -> dict[str, Any]:
        bank.reset()
        return bank.desk_view()

    app.mount("/", StaticFiles(directory=STATIC, html=True), name="static")
    return app
