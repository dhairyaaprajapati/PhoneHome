"""Runtime configuration, read from environment variables.

Every setting has a safe default, so `python -m phonehome_server` works with no configuration.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, replace
from pathlib import Path


@dataclass(frozen=True)
class Settings:
    data_dir: Path
    # Public address of the dashboard (e.g. https://phonehome.example.com). Used for links inside
    # push alerts and, when set, for an extra Origin check on dashboard requests.
    public_url: str
    # "auto" marks the session cookie Secure whenever the request arrived over HTTPS.
    cookie_secure: str
    session_hours: int
    argon2_time_cost: int
    argon2_memory_kib: int
    argon2_parallelism: int
    monitor_interval: float
    host: str
    port: int
    # Reverse proxies / tunnels whose X-Forwarded-* headers uvicorn should trust.
    forwarded_allow_ips: str
    # Theft Signal Network: allow plain-http push endpoints and adapter URLs beyond localhost
    # (only for a lab network such as docker compose; real services must use https).
    ssf_allow_http: bool = False

    @property
    def db_path(self) -> Path:
        return self.data_dir / "phonehome.db"


def load_settings(**overrides: object) -> Settings:
    env = os.environ.get
    settings = Settings(
        data_dir=Path(env("PHONEHOME_DATA_DIR", "data")).resolve(),
        public_url=env("PHONEHOME_PUBLIC_URL", "").strip().rstrip("/"),
        cookie_secure=env("PHONEHOME_COOKIE_SECURE", "auto").strip().lower(),
        session_hours=int(env("PHONEHOME_SESSION_HOURS", "12")),
        argon2_time_cost=int(env("PHONEHOME_ARGON2_TIME_COST", "3")),
        argon2_memory_kib=int(env("PHONEHOME_ARGON2_MEMORY_KIB", "65536")),
        argon2_parallelism=int(env("PHONEHOME_ARGON2_PARALLELISM", "4")),
        monitor_interval=float(env("PHONEHOME_MONITOR_INTERVAL", "15")),
        host=env("PHONEHOME_HOST", "127.0.0.1"),
        port=int(env("PHONEHOME_PORT", "8000")),
        forwarded_allow_ips=env("PHONEHOME_FORWARDED_ALLOW_IPS", "127.0.0.1"),
        ssf_allow_http=env("PHONEHOME_SSF_ALLOW_HTTP", "0").strip().lower() in ("1", "true", "yes"),
    )
    if overrides:
        settings = replace(settings, **overrides)  # type: ignore[arg-type]
    return settings
