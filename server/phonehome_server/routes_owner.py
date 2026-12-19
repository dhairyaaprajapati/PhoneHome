"""API used by the dashboard (the owner's laptop)."""

from __future__ import annotations

import asyncio
import json
import sqlite3
from typing import Any
from urllib.parse import urlsplit

import segno
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse
from starlette.concurrency import run_in_threadpool

from . import __version__, notify, services, signals
from .context import Context, client_ip, get_ctx, user_agent
from .models import (
    CommandIn,
    DeviceUpdateIn,
    LoginIn,
    LostModeIn,
    SettingsIn,
    SetupIn,
    TotpCodeIn,
    TotpDisableIn,
)
from .security import (
    constant_time_equals,
    hash_token,
    new_pairing_code,
    new_token,
    now,
    password_problem,
    totp_match,
    totp_new_secret,
    totp_uri,
)

router = APIRouter(prefix="/api")

COOKIE = "ph_session"
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
PAIRING_CODE_TTL = 10 * 60


# ---------------------------------------------------------------------------
# Sessions
# ---------------------------------------------------------------------------


def _cookie_secure(ctx: Context, request: Request) -> bool:
    if ctx.settings.cookie_secure == "always":
        return True
    if ctx.settings.cookie_secure == "never":
        return False
    return request.url.scheme == "https"


def _start_session(ctx: Context, request: Request, response: Response) -> str:
    token, csrf, t = new_token(32), new_token(24), now()
    ctx.db.run(
        "INSERT INTO sessions (token_hash, csrf_token, created_at, expires_at, ip, user_agent) VALUES (?, ?, ?, ?, ?, ?)",
        (hash_token(token), csrf, t, t + ctx.settings.session_hours * 3600, client_ip(request), user_agent(request)),
    )
    response.set_cookie(
        COOKIE, token, max_age=ctx.settings.session_hours * 3600, httponly=True,
        samesite="strict", secure=_cookie_secure(ctx, request), path="/",
    )
    return csrf


def _origin_allowed(ctx: Context, request: Request) -> bool:
    origin = request.headers.get("origin")
    if not origin or not ctx.settings.public_url:
        return True
    expected = urlsplit(ctx.settings.public_url)
    got = urlsplit(origin)
    host = request.headers.get("host", "")
    return (got.scheme, got.netloc) == (expected.scheme, expected.netloc) or got.netloc == host


async def require_owner(request: Request) -> sqlite3.Row:
    ctx = get_ctx(request)
    token = request.cookies.get(COOKIE)
    session = ctx.db.one("SELECT * FROM sessions WHERE token_hash = ?", (hash_token(token),)) if token else None
    if session is None or session["expires_at"] < now():
        raise HTTPException(401, "Please log in")
    if request.method not in SAFE_METHODS:
        # Defence in depth on top of SameSite=Strict cookies: a per-session CSRF token.
        if not constant_time_equals(request.headers.get("x-csrf-token", ""), session["csrf_token"]):
            raise HTTPException(403, "CSRF check failed: reload the page")
        if not _origin_allowed(ctx, request):
            raise HTTPException(403, "Request came from another site")
    return session


def _audit(ctx: Context, request: Request, action: str, detail: str = "", actor: str = "owner") -> None:
    services.audit(ctx, actor, action, detail, client_ip(request), user_agent(request))


def _device_or_404(ctx: Context, device_id: str) -> sqlite3.Row:
    device = services.get_device(ctx, device_id)
    if device is None:
        raise HTTPException(404, "No such phone")
    return device


# ---------------------------------------------------------------------------
# Setup and login
# ---------------------------------------------------------------------------


@router.get("/status")
async def status(request: Request) -> dict[str, Any]:
    ctx = get_ctx(request)
    return {"setup_required": ctx.db.one("SELECT 1 FROM owner") is None, "version": __version__}


@router.post("/setup")
async def setup(body: SetupIn, request: Request, response: Response) -> dict[str, Any]:
    ctx = get_ctx(request)
    if ctx.db.one("SELECT 1 FROM owner") is not None:
        raise HTTPException(409, "Already set up")
    if not ctx.setup_ip.allow(client_ip(request)):
        raise HTTPException(429, "Too many attempts. Wait a few minutes.")
    if not ctx.setup_token or not constant_time_equals(body.token.strip(), ctx.setup_token):
        _audit(ctx, request, "setup_failed", "wrong setup token", actor="anonymous")
        raise HTTPException(403, "Wrong setup token. Copy it from the server window or data/SETUP_TOKEN.txt.")
    problem = password_problem(body.username, body.password)
    if problem:
        raise HTTPException(422, problem)
    password_hash = await run_in_threadpool(ctx.passwords.hash, body.password)
    ctx.db.run(
        "INSERT INTO owner (id, username, password_hash, created_at) VALUES (1, ?, ?, ?)",
        (body.username, password_hash, now()),
    )
    ctx.consume_setup_token()
    _audit(ctx, request, "setup", f"owner account '{body.username}' created")
    return {"ok": True, "csrf_token": _start_session(ctx, request, response)}


@router.post("/login", response_model=None)
async def login(body: LoginIn, request: Request, response: Response) -> dict[str, Any] | JSONResponse:
    ctx = get_ctx(request)
    ip = client_ip(request)
    if ctx.login_ip.is_blocked(ip) or ctx.login_global.is_blocked("all"):
        wait = max(ctx.login_ip.retry_after(ip), ctx.login_global.retry_after("all"))
        _audit(ctx, request, "login_blocked", "rate limited", actor="anonymous")
        raise HTTPException(429, f"Too many failed logins. Try again in {wait} seconds.", headers={"Retry-After": str(wait)})

    owner = ctx.db.one("SELECT * FROM owner WHERE id = 1")
    stored = owner["password_hash"] if owner and constant_time_equals(owner["username"].lower(), body.username.lower()) else None
    if not await run_in_threadpool(ctx.passwords.verify, stored, body.password):
        ctx.login_ip.add(ip)
        ctx.login_global.add("all")
        _audit(ctx, request, "login_failed", f"username {body.username[:40]!r}", actor="anonymous")
        raise HTTPException(401, "Wrong username or password")
    assert owner is not None  # nosec B101 - verify() only succeeds with a stored hash

    if owner["totp_secret"]:
        if not body.totp:
            return JSONResponse(status_code=401, content={"detail": "Enter the 6-digit code from your authenticator app", "totp_required": True})
        step = totp_match(owner["totp_secret"], body.totp, owner["totp_last_step"])
        if step is None:
            ctx.login_ip.add(ip)
            ctx.login_global.add("all")
            _audit(ctx, request, "login_failed", "wrong or reused authenticator code", actor="anonymous")
            return JSONResponse(status_code=401, content={"detail": "Wrong or already-used code", "totp_required": True})
        ctx.db.run("UPDATE owner SET totp_last_step = ? WHERE id = 1", (step,))

    ctx.login_ip.reset(ip)
    if ctx.passwords.needs_rehash(owner["password_hash"]):
        new_hash = await run_in_threadpool(ctx.passwords.hash, body.password)
        ctx.db.run("UPDATE owner SET password_hash = ? WHERE id = 1", (new_hash,))
    _audit(ctx, request, "login")
    return {"ok": True, "csrf_token": _start_session(ctx, request, response)}


@router.post("/logout")
async def logout(request: Request, response: Response, session: sqlite3.Row = Depends(require_owner)) -> dict[str, Any]:
    ctx = get_ctx(request)
    ctx.db.run("DELETE FROM sessions WHERE token_hash = ?", (session["token_hash"],))
    response.delete_cookie(COOKIE, path="/")
    _audit(ctx, request, "logout")
    return {"ok": True}


@router.get("/me")
async def me(request: Request, session: sqlite3.Row = Depends(require_owner)) -> dict[str, Any]:
    ctx = get_ctx(request)
    owner = ctx.db.one("SELECT username, totp_secret FROM owner WHERE id = 1")
    return {
        "username": owner["username"] if owner else "",
        "csrf_token": session["csrf_token"],
        "totp_enabled": bool(owner and owner["totp_secret"]),
        "server_fingerprint": ctx.server_key.fingerprint,
        "public_url": ctx.settings.public_url,
        "version": __version__,
    }


# ---------------------------------------------------------------------------
# Phones
# ---------------------------------------------------------------------------


@router.get("/devices", dependencies=[Depends(require_owner)])
async def list_devices(request: Request) -> dict[str, Any]:
    ctx = get_ctx(request)
    rows = ctx.db.all("SELECT * FROM devices WHERE revoked = 0 ORDER BY paired_at")
    return {"devices": [services.device_summary(row) for row in rows]}


@router.get("/devices/{device_id}", dependencies=[Depends(require_owner)])
async def device_detail(device_id: str, request: Request, hours: int = 24) -> dict[str, Any]:
    ctx = get_ctx(request)
    device = _device_or_404(ctx, device_id)
    hours = min(max(hours, 1), 24 * 30)
    path = ctx.db.all(
        "SELECT ts, lat, lon, accuracy, speed, source FROM locations WHERE device_id = ? AND ts >= ?"
        " ORDER BY ts DESC LIMIT 1000",
        (device_id, now() - hours * 3600),
    )
    events = ctx.db.all(
        "SELECT type, ts, data_json FROM events WHERE device_id = ? ORDER BY ts DESC, id DESC LIMIT 60", (device_id,)
    )
    commands = ctx.db.all("SELECT * FROM commands WHERE device_id = ? ORDER BY id DESC LIMIT 25", (device_id,))
    status_data = json.loads(device["status_json"]) if device["status_json"] else {}
    return {
        "device": services.device_summary(device),
        "status": status_data,
        "posture": services.evaluate_posture(status_data),
        "path": [dict(row) for row in reversed(path)],
        "events": [{"type": e["type"], "ts": e["ts"], "data": json.loads(e["data_json"])} for e in events],
        "commands": [services._command_dict(c) for c in commands],
    }


@router.post("/devices/{device_id}/commands", dependencies=[Depends(require_owner)])
async def send_command(device_id: str, body: CommandIn, request: Request) -> dict[str, Any]:
    ctx = get_ctx(request)
    _device_or_404(ctx, device_id)
    try:
        params = services.validate_command_params(body.type, body.params)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from None
    command = services.create_command(ctx, device_id, body.type, params)
    _audit(ctx, request, f"command:{body.type}", f"device {device_id} {json.dumps(params)}")
    return command


@router.post("/devices/{device_id}/lost-mode", dependencies=[Depends(require_owner)])
async def lost_mode(device_id: str, body: LostModeIn, request: Request) -> dict[str, Any]:
    ctx = get_ctx(request)
    device = _device_or_404(ctx, device_id)
    services.set_lost_mode(ctx, device_id, body.enabled, body.message, body.contact, body.siren)
    _audit(ctx, request, "lost_mode_on" if body.enabled else "lost_mode_off", f"device {device_id}")
    if body.enabled and device["mode"] != "lost":
        services.raise_alert(ctx, device, "warning", "lost_mode", "Lost Mode switched on",
                             "The phone locks, reports its location every 30 seconds and blocks protected apps.",
                             device["last_lat"], device["last_lon"])
        # Missing, not yet stolen: linked services get a MEDIUM risk level and can ask for extra checks.
        signals.escalate(ctx, device, "medium", "lost_mode", "Lost Mode switched on by the owner", initiating_entity="user")
    elif not body.enabled and device["mode"] == "lost":
        services.raise_alert(ctx, device, "info", "lost_mode", "Lost Mode switched off", "Back to normal protection.")
    return services.device_summary(_device_or_404(ctx, device_id))


@router.patch("/devices/{device_id}", dependencies=[Depends(require_owner)])
async def rename_device(device_id: str, body: DeviceUpdateIn, request: Request) -> dict[str, Any]:
    ctx = get_ctx(request)
    _device_or_404(ctx, device_id)
    ctx.db.run("UPDATE devices SET name = ? WHERE id = ?", (body.name.strip(), device_id))
    _audit(ctx, request, "device_renamed", f"device {device_id} -> {body.name.strip()}")
    return services.device_summary(_device_or_404(ctx, device_id))


@router.delete("/devices/{device_id}", dependencies=[Depends(require_owner)])
async def remove_device(device_id: str, request: Request) -> dict[str, Any]:
    ctx = get_ctx(request)
    _device_or_404(ctx, device_id)
    # Revoking keeps the history but makes the phone's key useless immediately.
    ctx.db.run("UPDATE devices SET revoked = 1, online = 0 WHERE id = ?", (device_id,))
    ctx.hub.wake_device(device_id)
    ctx.hub.publish({"type": "device", "device_id": device_id})
    _audit(ctx, request, "device_removed", f"device {device_id}")
    return {"ok": True}


@router.post("/pairing-codes", dependencies=[Depends(require_owner)])
async def create_pairing_code(request: Request) -> dict[str, Any]:
    ctx = get_ctx(request)
    t = now()
    for _ in range(5):
        code = new_pairing_code()
        try:
            ctx.db.run(
                "INSERT INTO pairing_codes (code_hash, created_at, expires_at) VALUES (?, ?, ?)",
                (hash_token(code), t, t + PAIRING_CODE_TTL),
            )
            break
        except sqlite3.IntegrityError:
            continue
    else:
        raise HTTPException(500, "Couldn't create a code, try again")
    ctx.pair_failures = 0
    _audit(ctx, request, "pairing_code_created")
    return {"code": code, "expires_at": t + PAIRING_CODE_TTL, "server_fingerprint": ctx.server_key.fingerprint}


# ---------------------------------------------------------------------------
# Alerts, audit log, settings
# ---------------------------------------------------------------------------


@router.get("/alerts", dependencies=[Depends(require_owner)])
async def list_alerts(request: Request, limit: int = 100, device_id: str | None = None) -> dict[str, Any]:
    ctx = get_ctx(request)
    limit = min(max(limit, 1), 500)
    if device_id:
        rows = ctx.db.all("SELECT * FROM alerts WHERE device_id = ? ORDER BY id DESC LIMIT ?", (device_id, limit))
    else:
        rows = ctx.db.all("SELECT * FROM alerts ORDER BY id DESC LIMIT ?", (limit,))
    unread = ctx.db.one("SELECT COUNT(*) AS n FROM alerts WHERE acknowledged = 0")
    alerts = [{**dict(row), "acknowledged": bool(row["acknowledged"])} for row in rows]
    return {"alerts": alerts, "unread": unread["n"] if unread else 0}


@router.post("/alerts/{alert_id}/ack", dependencies=[Depends(require_owner)])
async def ack_alert(alert_id: int, request: Request) -> dict[str, Any]:
    get_ctx(request).db.run("UPDATE alerts SET acknowledged = 1 WHERE id = ?", (alert_id,))
    return {"ok": True}


@router.post("/alerts/ack-all", dependencies=[Depends(require_owner)])
async def ack_all(request: Request) -> dict[str, Any]:
    get_ctx(request).db.run("UPDATE alerts SET acknowledged = 1 WHERE acknowledged = 0")
    return {"ok": True}


@router.get("/photos/{photo_id}", dependencies=[Depends(require_owner)])
async def get_photo(photo_id: int, request: Request) -> FileResponse:
    """An intruder photo. Owner-only, never cached (Cache-Control: no-store on /api/)."""
    ctx = get_ctx(request)
    row = ctx.db.one("SELECT file FROM photos WHERE id = ?", (photo_id,))
    path = services.photos_dir(ctx) / row["file"] if row else None
    if path is None or not path.is_file():
        raise HTTPException(404, "That photo is no longer available")
    return FileResponse(path, media_type="image/jpeg")


@router.get("/audit", dependencies=[Depends(require_owner)])
async def audit_log(request: Request, limit: int = 200) -> dict[str, Any]:
    rows = get_ctx(request).db.all("SELECT * FROM audit ORDER BY id DESC LIMIT ?", (min(max(limit, 1), 1000),))
    return {"entries": [dict(row) for row in rows]}


@router.get("/settings", dependencies=[Depends(require_owner)])
async def read_settings(request: Request) -> dict[str, Any]:
    cfg = services.get_settings(get_ctx(request))
    token_set = bool(cfg.pop("ntfy_token", ""))
    return {**cfg, "ntfy_token_set": token_set}  # secrets are write-only


@router.put("/settings", dependencies=[Depends(require_owner)])
async def write_settings(body: SettingsIn, request: Request) -> dict[str, Any]:
    ctx = get_ctx(request)
    values = body.model_dump(exclude_unset=True)  # only what was sent: other settings stay as they are
    if values.get("ntfy_token", "") is None:
        values.pop("ntfy_token")
    values = {key: str(value) for key, value in values.items()}
    services.save_settings(ctx, values)
    _audit(ctx, request, "settings_changed", ", ".join(sorted(values)))
    return await read_settings(request)


@router.post("/settings/test-alert", dependencies=[Depends(require_owner)])
async def test_alert(request: Request) -> dict[str, Any]:
    ctx = get_ctx(request)
    cfg = services.get_settings(ctx)
    if not (cfg["ntfy_url"] or cfg["webhook_url"]):
        raise HTTPException(400, "Add an ntfy topic or a webhook first")
    alert = {"id": 0, "device_id": None, "ts": now(), "severity": "warning", "kind": "test",
             "title": "Test alert", "body": "If you can read this, PhoneHome alerts reach you.", "lat": None, "lon": None}
    errors = await notify.deliver(alert, None, cfg, ctx.settings.public_url)
    _audit(ctx, request, "test_alert", "ok" if not errors else "; ".join(errors))
    return {"ok": not errors, "errors": errors}


# ---------------------------------------------------------------------------
# Two-factor authentication
# ---------------------------------------------------------------------------


@router.post("/totp/setup", dependencies=[Depends(require_owner)])
async def totp_setup(request: Request) -> dict[str, Any]:
    ctx = get_ctx(request)
    owner = ctx.db.one("SELECT username, totp_secret FROM owner WHERE id = 1")
    if owner is None or owner["totp_secret"]:
        raise HTTPException(409, "Two-factor is already on")
    secret = totp_new_secret()
    ctx.db.run("UPDATE owner SET totp_pending = ? WHERE id = 1", (secret,))
    uri = totp_uri(secret, owner["username"])
    return {"secret": secret, "uri": uri, "qr": segno.make(uri, error="m").svg_data_uri(scale=5, border=2)}


@router.post("/totp/enable", dependencies=[Depends(require_owner)])
async def totp_enable(body: TotpCodeIn, request: Request) -> dict[str, Any]:
    ctx = get_ctx(request)
    owner = ctx.db.one("SELECT totp_pending FROM owner WHERE id = 1")
    if owner is None or not owner["totp_pending"]:
        raise HTTPException(400, "Start two-factor setup first")
    step = totp_match(owner["totp_pending"], body.code, 0)
    if step is None:
        raise HTTPException(400, "That code didn't match. Check the time on your phone and try again.")
    ctx.db.run("UPDATE owner SET totp_secret = totp_pending, totp_pending = NULL, totp_last_step = ? WHERE id = 1", (step,))
    _audit(ctx, request, "totp_enabled")
    return {"ok": True}


@router.post("/totp/disable", dependencies=[Depends(require_owner)])
async def totp_disable(body: TotpDisableIn, request: Request) -> dict[str, Any]:
    ctx = get_ctx(request)
    owner = ctx.db.one("SELECT * FROM owner WHERE id = 1")
    if owner is None or not owner["totp_secret"]:
        raise HTTPException(400, "Two-factor is not on")
    password_ok = await run_in_threadpool(ctx.passwords.verify, owner["password_hash"], body.password)
    step = totp_match(owner["totp_secret"], body.code, owner["totp_last_step"])
    if not password_ok or step is None:
        _audit(ctx, request, "totp_disable_failed")
        raise HTTPException(403, "Password or code is wrong")
    ctx.db.run("UPDATE owner SET totp_secret = NULL, totp_last_step = 0 WHERE id = 1")
    _audit(ctx, request, "totp_disabled")
    return {"ok": True}


# ---------------------------------------------------------------------------
# Live updates (Server-Sent Events)
# ---------------------------------------------------------------------------


@router.get("/stream")
async def stream(request: Request, session: sqlite3.Row = Depends(require_owner)) -> StreamingResponse:
    ctx = get_ctx(request)
    queue = ctx.hub.subscribe()
    token_hash = session["token_hash"]

    async def events() -> Any:
        try:
            yield "retry: 3000\n\n"
            while True:
                try:
                    message = await asyncio.wait_for(queue.get(), timeout=15)
                    yield f"data: {json.dumps(message)}\n\n"
                except (asyncio.TimeoutError, TimeoutError):
                    live = ctx.db.one("SELECT 1 FROM sessions WHERE token_hash = ? AND expires_at >= ?", (token_hash, now()))
                    if live is None or await request.is_disconnected():
                        break
                    yield ": keep-alive\n\n"
        finally:
            ctx.hub.unsubscribe(queue)

    return StreamingResponse(events(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-store", "X-Accel-Buffering": "no"})
