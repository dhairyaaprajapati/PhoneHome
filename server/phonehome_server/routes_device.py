"""API used by the phone. Every request is signed with the phone's hardware-backed key (see docs/PROTOCOL.md)."""

from __future__ import annotations

import asyncio
import json
import re
import secrets
import sqlite3
from typing import Any, TypeVar

from fastapi import APIRouter, HTTPException, Request, Response
from pydantic import BaseModel, ValidationError

from . import services
from .context import Context, client_ip, get_ctx
from .models import CheckinIn, PairIn, PollIn
from .security import (
    DEVICE_ID_RE,
    MAX_CLOCK_SKEW,
    NONCE_RE,
    canonical_request,
    canonical_response,
    hash_token,
    key_fingerprint,
    load_public_key,
    now,
    verify_signature,
)

router = APIRouter(prefix="/api/device")

MAX_BODY = 64 * 1024
MAX_PHOTO = 1_500_000
PAIRING_DEVICE_ID = "new"
MAX_PAIR_FAILURES = 10
EVENT_UID_RE = re.compile(r"[A-Za-z0-9-]{8,64}")
Model = TypeVar("Model", bound=BaseModel)


async def _read_body(request: Request, limit: int = MAX_BODY) -> bytes:
    declared = request.headers.get("content-length", "0")
    if not declared.isdigit() or int(declared) > limit:
        raise HTTPException(413, "Request too large")
    body = await request.body()
    if len(body) > limit:
        raise HTTPException(413, "Request too large")
    return body


def _parse(model: type[Model], body: bytes) -> Model:
    try:
        return model.model_validate_json(body or b"{}")
    except ValidationError as exc:
        raise HTTPException(422, f"Invalid request: {exc.errors()[0].get('msg', 'bad field')}") from None


def _signature_headers(request: Request) -> tuple[str, int, str, str]:
    device_id = request.headers.get("x-ph-device", "")
    timestamp = request.headers.get("x-ph-timestamp", "")
    nonce = request.headers.get("x-ph-nonce", "")
    signature = request.headers.get("x-ph-signature", "")
    if not (timestamp.isdigit() and NONCE_RE.fullmatch(nonce) and 0 < len(signature) <= 200):
        raise HTTPException(401, "Missing or malformed signature headers")
    if abs(now() - int(timestamp)) > MAX_CLOCK_SKEW:
        raise HTTPException(401, "Clock skew too large: check the phone's date and time")
    return device_id, int(timestamp), nonce, signature


async def authenticate(request: Request, max_body: int = MAX_BODY) -> tuple[sqlite3.Row, str, bytes]:
    """Verify a signed device request. Returns (device, nonce, raw body).

    Cheap checks first; the nonce is stored only after the signature is valid, so unauthenticated
    traffic can't fill the replay table. The body is parsed only after it is authenticated.
    """
    ctx = get_ctx(request)
    body = await _read_body(request, max_body)
    device_id, timestamp, nonce, signature = _signature_headers(request)
    if not DEVICE_ID_RE.fullmatch(device_id):
        raise HTTPException(401, "Unknown device")
    if not ctx.device_rate.allow(device_id):
        raise HTTPException(429, "Slow down")
    device = ctx.db.one("SELECT * FROM devices WHERE id = ?", (device_id,))
    if device is None or device["revoked"]:
        raise HTTPException(401, "Unknown or removed device")
    message = canonical_request(request.method, request.url.path, device_id, timestamp, nonce, body)
    if not verify_signature(load_public_key(device["public_key"]), signature, message):
        raise HTTPException(401, "Bad signature")
    try:
        ctx.db.run("INSERT INTO nonces (device_id, nonce, ts) VALUES (?, ?, ?)", (device_id, nonce, now()))
    except sqlite3.IntegrityError:
        raise HTTPException(401, "Replayed request") from None
    return device, nonce, body


def signed_json(ctx: Context, device_id: str, nonce: str, payload: dict[str, Any]) -> Response:
    """JSON response signed with the server key, bound to the request nonce."""
    body = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    signature = ctx.server_key.sign(canonical_response(device_id, nonce, body))
    return Response(content=body, media_type="application/json", headers={"X-PH-Signature": signature})


def _reply(ctx: Context, device_id: str, nonce: str) -> Response:
    device = services.get_device(ctx, device_id)
    if device is None:
        raise HTTPException(401, "Unknown or removed device")
    commands = services.take_commands(ctx, device_id)
    return signed_json(ctx, device_id, nonce, {"config": services.device_config(device), "commands": commands})


@router.post("/pair")
async def pair(request: Request) -> Response:
    """Enrol a phone with a one-time code. The request must be signed by the key being enrolled
    (proof of possession, like a certificate signing request)."""
    ctx = get_ctx(request)
    ip = client_ip(request)
    if not ctx.pair_ip.allow(ip):
        raise HTTPException(429, "Too many pairing attempts. Wait a few minutes.")
    body = await _read_body(request)
    data = _parse(PairIn, body)
    device_header, timestamp, nonce, signature = _signature_headers(request)
    if device_header != PAIRING_DEVICE_ID:
        raise HTTPException(401, "Pairing requests use the device id 'new'")
    try:
        public_key = load_public_key(data.public_key)
    except ValueError as exc:
        raise HTTPException(422, f"public_key: {exc}") from None
    message = canonical_request("POST", request.url.path, PAIRING_DEVICE_ID, timestamp, nonce, body)
    if not verify_signature(public_key, signature, message):
        raise HTTPException(401, "Signature doesn't match the public key")

    t = now()
    device_id = secrets.token_hex(12)
    with ctx.db.tx() as c:
        code = c.execute(
            "SELECT code_hash FROM pairing_codes WHERE code_hash = ? AND used_at IS NULL AND expires_at >= ?",
            (hash_token(data.code), t),
        ).fetchone()
        if code is not None:
            c.execute("UPDATE pairing_codes SET used_at = ? WHERE code_hash = ?", (t, code["code_hash"]))
            c.execute(
                "INSERT INTO devices (id, name, model, os_version, app_version, public_key, key_level, paired_at, last_seen, last_ip, online)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1)",
                (device_id, data.name.strip(), data.model, data.os_version, data.app_version, data.public_key,
                 data.key_level, t, t, ip),
            )

    if code is None:
        ctx.pair_failures += 1
        services.audit(ctx, "anonymous", "pair_failed", f"attempt {ctx.pair_failures}", ip)
        if ctx.pair_failures >= MAX_PAIR_FAILURES:
            ctx.db.run("UPDATE pairing_codes SET expires_at = 0 WHERE used_at IS NULL")
            ctx.pair_failures = 0
            services.raise_alert(ctx, None, "warning", "pairing", "Pairing codes cancelled",
                                 f"{MAX_PAIR_FAILURES} wrong pairing codes were tried. Create a new code to pair a phone.")
        raise HTTPException(403, "Wrong or expired pairing code")

    device = services.get_device(ctx, device_id)
    assert device is not None  # nosec B101 - just inserted in the same request
    services.audit(ctx, f"device:{device_id}", "paired", f"{data.name} ({data.model or 'unknown model'})", ip)
    services.raise_alert(ctx, device, "info", "paired", "New phone paired",
                         f"{data.name} ({data.model or 'unknown model'}) was added. Key: {data.key_level or 'unknown'}.")
    return signed_json(ctx, device_id, nonce, {
        "device_id": device_id,
        "server_public_key": ctx.server_key.public_b64,
        "server_fingerprint": ctx.server_key.fingerprint,
        "device_fingerprint": key_fingerprint(data.public_key),
        "config": services.device_config(device),
    })


@router.post("/checkin")
async def checkin(request: Request) -> Response:
    """Heartbeat: status, location, queued events and command results in one round trip."""
    ctx = get_ctx(request)
    device, nonce, body = await authenticate(request)
    data = _parse(CheckinIn, body)
    device = services.mark_seen(ctx, device, client_ip(request))
    if data.status:
        services.apply_status(ctx, device, data.status)
    if data.location is not None:
        with ctx.db.tx() as c:
            services.record_location(c, device["id"], data.location, data.location_source)
    for event in sorted(data.events, key=lambda e: e.ts):
        fresh = services.get_device(ctx, device["id"])
        if fresh is not None:
            services.handle_event(ctx, fresh, event)
    for result in data.results:
        services.complete_command(ctx, device["id"], result)
    ctx.hub.publish({"type": "device", "device_id": device["id"]})
    return _reply(ctx, device["id"], nonce)


@router.post("/photo/{event_uid}")
async def photo(event_uid: str, request: Request) -> Response:
    """Intruder photo from the phone's owner-check screen: a raw JPEG body, signed like every other request.
    The event id is part of the signed path, so a photo can't be re-attached to a different event."""
    ctx = get_ctx(request)
    if not EVENT_UID_RE.fullmatch(event_uid):
        raise HTTPException(422, "Bad event id")
    device, nonce, body = await authenticate(request, max_body=MAX_PHOTO)
    if not body.startswith(b"\xff\xd8\xff"):
        raise HTTPException(422, "Only JPEG images are accepted")
    if not ctx.photo_rate.allow(device["id"]):
        raise HTTPException(429, "Too many photos")
    photo_id = services.save_photo(ctx, device, event_uid, body)
    services.audit(ctx, f"device:{device['id']}", "photo_received", f"event {event_uid}, {len(body)} bytes", client_ip(request))
    return signed_json(ctx, device["id"], nonce, {"ok": True, "photo_id": photo_id})


@router.post("/poll")
async def poll(request: Request) -> Response:
    """Long-poll: held open until a command arrives, the mode changes, or `wait` seconds pass.
    Gives near-instant remote control without Google push services."""
    ctx = get_ctx(request)
    device, nonce, body = await authenticate(request)
    data = _parse(PollIn, body)
    device = services.mark_seen(ctx, device, client_ip(request))
    wake = ctx.hub.device_event(device["id"])
    wake.clear()  # clear before checking, so a command created in between still wakes us
    has_work = bool(ctx.db.one(
        "SELECT 1 FROM commands WHERE device_id = ? AND (status = 'pending' OR (status = 'delivered' AND delivered_at < ?))",
        (device["id"], now() - services.REDELIVER_AFTER),
    ))
    if not has_work and data.wait > 0:
        try:
            await asyncio.wait_for(wake.wait(), timeout=data.wait)
        except (asyncio.TimeoutError, TimeoutError):
            pass
        if await request.is_disconnected():
            return Response(status_code=204)  # phone gave up; keep commands for its next poll
    return _reply(ctx, device["id"], nonce)
