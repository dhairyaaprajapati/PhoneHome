"""Application factory."""

from __future__ import annotations

import asyncio
import contextlib
import logging
from collections.abc import AsyncIterator
from pathlib import Path

from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles
from starlette.datastructures import MutableHeaders
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from . import __version__, routes_device, routes_owner, routes_signals, routes_ssf, services
from .config import Settings, load_settings
from .context import Context
from .db import Database
from .security import Passwords, ServerKey
from .ssf import SetSigner

log = logging.getLogger("phonehome")
STATIC_DIR = Path(__file__).parent / "static"

# Strict Content Security Policy: only our own scripts and styles run on the dashboard.
CSP = "; ".join([
    "default-src 'self'",
    "script-src 'self'",
    "style-src 'self'",
    "img-src 'self' data: https://*.basemaps.cartocdn.com",
    "connect-src 'self'",
    "font-src 'self'",
    "object-src 'none'",
    "base-uri 'none'",
    "form-action 'self'",
    "frame-ancestors 'none'",
])


class SecurityHeaders:
    """Pure ASGI middleware (it doesn't buffer, so it is safe for long-polls and event streams)."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        is_api = scope.get("path", "").startswith(("/api/", "/ssf/", "/.well-known/"))
        is_https = scope.get("scheme") == "https"

        async def send_with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                headers["Content-Security-Policy"] = CSP
                headers["X-Content-Type-Options"] = "nosniff"
                headers["X-Frame-Options"] = "DENY"
                headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
                headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=(), payment=(), usb=()"
                headers["Cross-Origin-Opener-Policy"] = "same-origin"
                if is_api:
                    headers["Cache-Control"] = "no-store"
                if is_https:
                    headers["Strict-Transport-Security"] = "max-age=31536000"
            await send(message)

        await self.app(scope, receive, send_with_headers)


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or load_settings()
    settings.data_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    ctx = Context(
        settings=settings,
        db=Database(settings.db_path),
        passwords=Passwords(settings.argon2_time_cost, settings.argon2_memory_kib, settings.argon2_parallelism),
        server_key=ServerKey(settings.data_dir / "server_key.pem"),
        set_signer=SetSigner(settings.data_dir / "ssf_signing_key.pem"),
    )
    if ctx.db.one("SELECT 1 FROM owner") is None:
        ctx.issue_setup_token()

    @contextlib.asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        monitor = asyncio.create_task(services.monitor_loop(ctx))
        log.info("PhoneHome %s ready. Server key fingerprint: %s", __version__, ctx.server_key.fingerprint)
        try:
            yield
        finally:
            monitor.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await monitor

    app = FastAPI(title="PhoneHome", version=__version__, lifespan=lifespan,
                  docs_url=None, redoc_url=None, openapi_url=None)
    app.state.ctx = ctx
    app.add_middleware(SecurityHeaders)
    app.include_router(routes_owner.router)
    app.include_router(routes_signals.router)
    app.include_router(routes_device.router)
    app.include_router(routes_ssf.router)
    app.mount("/", StaticFiles(directory=STATIC_DIR, html=True), name="dashboard")
    return app


def __getattr__(name: str) -> FastAPI:
    # Lets `uvicorn phonehome_server.main:app` work without creating an app at import time.
    if name == "app":
        return create_app()
    raise AttributeError(name)
