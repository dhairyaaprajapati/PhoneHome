"""Request schemas. Every field has bounds: nothing from a phone or a browser is trusted blindly."""

from __future__ import annotations

import re
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator

COMMAND_TYPES = ("locate", "ring", "stop_ring", "lock", "message")
EMAIL_RE = re.compile(r"[^@\s]{1,100}@[^@\s]{1,100}\.[^@\s]{1,40}")


def _email(value: str) -> str:
    value = value.strip()
    if value and not EMAIL_RE.fullmatch(value):
        raise ValueError("must be an email address")
    return value


# ---------------------------------------------------------------------------
# Device API
# ---------------------------------------------------------------------------


class LocationIn(BaseModel):
    lat: float = Field(ge=-90, le=90)
    lon: float = Field(ge=-180, le=180)
    accuracy: float | None = Field(default=None, ge=0, le=1_000_000)
    altitude: float | None = Field(default=None, ge=-1_000, le=100_000)
    speed: float | None = Field(default=None, ge=0, le=1_000)
    bearing: float | None = Field(default=None, ge=0, le=360)
    provider: str | None = Field(default=None, max_length=32)
    time: int | None = Field(default=None, ge=0)  # milliseconds since the epoch


class EventIn(BaseModel):
    id: str = Field(min_length=8, max_length=64, pattern=r"^[A-Za-z0-9-]+$")
    type: str = Field(min_length=2, max_length=40, pattern=r"^[a-z_]+$")
    ts: int = Field(ge=0)
    data: dict[str, Any] = Field(default_factory=dict)
    location: LocationIn | None = None


class ResultIn(BaseModel):
    id: int
    status: Literal["done", "failed"]
    detail: str | None = Field(default=None, max_length=500)


class CheckinIn(BaseModel):
    status: dict[str, Any] | None = None
    location: LocationIn | None = None
    location_source: Literal["heartbeat", "locate", "lost"] = "heartbeat"
    events: list[EventIn] = Field(default_factory=list, max_length=100)
    results: list[ResultIn] = Field(default_factory=list, max_length=50)


class PollIn(BaseModel):
    wait: int = Field(default=50, ge=0, le=55)


class PairIn(BaseModel):
    code: str = Field(pattern=r"^\d{6}$")
    public_key: str = Field(min_length=40, max_length=400)
    name: str = Field(min_length=1, max_length=60)
    model: str | None = Field(default=None, max_length=80)
    os_version: str | None = Field(default=None, max_length=40)
    app_version: str | None = Field(default=None, max_length=20)
    key_level: str | None = Field(default=None, max_length=20)


# ---------------------------------------------------------------------------
# Owner (dashboard) API
# ---------------------------------------------------------------------------


class SetupIn(BaseModel):
    token: str = Field(min_length=1, max_length=200)
    username: str = Field(min_length=3, max_length=40, pattern=r"^[A-Za-z0-9_.-]+$")
    password: str = Field(min_length=1, max_length=200)


class LoginIn(BaseModel):
    username: str = Field(min_length=1, max_length=40)
    password: str = Field(min_length=1, max_length=200)
    totp: str | None = Field(default=None, max_length=12)


class CommandIn(BaseModel):
    type: Literal["locate", "ring", "stop_ring", "lock", "message"]
    params: dict[str, Any] = Field(default_factory=dict)


class LostModeIn(BaseModel):
    enabled: bool
    message: str | None = Field(default=None, max_length=300)
    contact: str | None = Field(default=None, max_length=80)
    siren: bool = False


class DeviceUpdateIn(BaseModel):
    name: str = Field(min_length=1, max_length=60)


class SettingsIn(BaseModel):
    ntfy_url: str = Field(default="", max_length=300)
    ntfy_token: str | None = Field(default=None, max_length=200)  # None keeps the stored token
    webhook_url: str = Field(default="", max_length=500)
    retention_days: int = Field(default=30, ge=1, le=3650)
    offline_minutes: int = Field(default=5, ge=1, le=1440)
    auto_lost_failed_unlocks: int = Field(default=0, ge=0, le=50)
    auto_lost_on_guard_fail: int = Field(default=1, ge=0, le=1)
    default_lost_message: str = Field(default="", max_length=300)
    default_lost_contact: str = Field(default="", max_length=80)
    signals_enabled: int = Field(default=1, ge=0, le=1)
    signals_auto_high: int = Field(default=1, ge=0, le=1)
    owner_email: str = Field(default="", max_length=200)

    @field_validator("owner_email")
    @classmethod
    def _owner_email(cls, value: str) -> str:
        return _email(value)

    @field_validator("ntfy_url", "webhook_url")
    @classmethod
    def _http_url(cls, value: str) -> str:
        value = value.strip()
        if value and not value.lower().startswith(("https://", "http://")):
            raise ValueError("must start with https:// (or http:// on your own network)")
        return value


class TotpCodeIn(BaseModel):
    code: str = Field(min_length=6, max_length=12)


class TotpDisableIn(BaseModel):
    password: str = Field(min_length=1, max_length=200)
    code: str = Field(min_length=6, max_length=12)


# ---------------------------------------------------------------------------
# Theft Signal Network (dashboard side)
# ---------------------------------------------------------------------------


class SignalServiceIn(BaseModel):
    name: str = Field(min_length=1, max_length=60)
    subject_email: str = Field(default="", max_length=200)

    @field_validator("subject_email")
    @classmethod
    def _subject_email(cls, value: str) -> str:
        return _email(value)


class StreamStatusIn(BaseModel):
    status: Literal["enabled", "paused", "disabled"]


class AdapterIn(BaseModel):
    enabled: bool = False
    config: dict[str, str | None] = Field(default_factory=dict, max_length=10)


class SignalTestIn(BaseModel):
    client_id: str | None = Field(default=None, max_length=64)
