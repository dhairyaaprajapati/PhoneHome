"""Shared application state, created once per app instance."""

from __future__ import annotations

import asyncio
import logging
import sys
from dataclasses import dataclass, field
from typing import Any

from fastapi import Request

from .config import Settings
from .db import Database
from .hub import Hub
from .security import Passwords, RateLimiter, ServerKey, new_token, write_private_file
from .ssf import SetSigner

log = logging.getLogger("phonehome")


@dataclass
class Context:
    settings: Settings
    db: Database
    passwords: Passwords
    server_key: ServerKey
    set_signer: SetSigner
    hub: Hub = field(default_factory=Hub)
    # Abuse protection
    login_ip: RateLimiter = field(default_factory=lambda: RateLimiter(5, 15 * 60))
    login_global: RateLimiter = field(default_factory=lambda: RateLimiter(30, 15 * 60))
    setup_ip: RateLimiter = field(default_factory=lambda: RateLimiter(10, 15 * 60))
    pair_ip: RateLimiter = field(default_factory=lambda: RateLimiter(10, 10 * 60))
    device_rate: RateLimiter = field(default_factory=lambda: RateLimiter(300, 5 * 60))
    photo_rate: RateLimiter = field(default_factory=lambda: RateLimiter(30, 60 * 60))
    token_ip: RateLimiter = field(default_factory=lambda: RateLimiter(20, 10 * 60))
    pair_failures: int = 0
    setup_token: str | None = None
    background: set[asyncio.Task[Any]] = field(default_factory=set)
    # Theft Signal Network delivery. Tests replace http_transport with a fake network.
    http_transport: Any = None
    signal_wanted: bool = False
    _signal_lock: asyncio.Lock | None = None

    def signal_lock(self) -> asyncio.Lock:
        if self._signal_lock is None:
            self._signal_lock = asyncio.Lock()
        return self._signal_lock

    @property
    def setup_token_path(self):  # noqa: ANN201
        return self.settings.data_dir / "SETUP_TOKEN.txt"

    def issue_setup_token(self) -> None:
        """First run only: like Jenkins, the dashboard can't be claimed without a token printed on the server."""
        self.setup_token = new_token(18)
        write_private_file(self.setup_token_path, (self.setup_token + "\n").encode())
        banner = (
            "\n" + "=" * 66 + "\n"
            "  PhoneHome first-run setup\n"
            "  Open the dashboard and paste this one-time setup token:\n\n"
            f"      {self.setup_token}\n\n"
            f"  (also saved to {self.setup_token_path}; deleted after setup)\n" + "=" * 66 + "\n"
        )
        print(banner, file=sys.stderr, flush=True)

    def consume_setup_token(self) -> None:
        self.setup_token = None
        try:
            self.setup_token_path.unlink()
        except FileNotFoundError:
            pass


def get_ctx(request: Request) -> Context:
    return request.app.state.ctx


def client_ip(request: Request) -> str:
    # uvicorn already replaced this with the X-Forwarded-For address if the proxy is trusted.
    return request.client.host if request.client else "unknown"


def user_agent(request: Request) -> str:
    return request.headers.get("user-agent", "")[:200]
