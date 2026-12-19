"""Dashboard API for the Theft Signal Network: linked services, adapters, theft reports."""

from __future__ import annotations

import secrets
import sqlite3
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request

from . import adapters, services, signals, ssf
from .context import client_ip, get_ctx, user_agent
from .models import AdapterIn, SignalServiceIn, SignalTestIn, StreamStatusIn
from .routes_owner import require_owner

router = APIRouter(prefix="/api", dependencies=[Depends(require_owner)])


def _audit(request: Request, action: str, detail: str = "") -> None:
    services.audit(get_ctx(request), "owner", action, detail, client_ip(request), user_agent(request))


def _device(request: Request, device_id: str) -> sqlite3.Row:
    device = services.get_device(get_ctx(request), device_id)
    if device is None:
        raise HTTPException(404, "No such phone")
    return device


def _client(request: Request, client_id: str) -> sqlite3.Row:
    client = get_ctx(request).db.one("SELECT * FROM ssf_clients WHERE client_id = ? AND revoked = 0", (client_id,))
    if client is None:
        raise HTTPException(404, "No such linked service")
    return client


@router.get("/signals")
async def overview(request: Request) -> dict[str, Any]:
    ctx = get_ctx(request)
    issuer = ssf.issuer_for(ctx, str(request.base_url))
    cfg = services.get_settings(ctx)
    clients = ctx.db.all("SELECT * FROM ssf_clients WHERE revoked = 0 ORDER BY created_at")
    incidents = ctx.db.all("SELECT * FROM incidents ORDER BY id DESC LIMIT 10")
    open_rows = ctx.db.all("SELECT * FROM incidents WHERE closed_at IS NULL AND device_id IS NOT NULL")
    return {
        "enabled": cfg["signals_enabled"] == "1",
        "auto_high": cfg["signals_auto_high"] == "1",
        "owner_email": cfg["owner_email"],
        "issuer": issuer,
        "metadata_url": f"{issuer}/.well-known/ssf-configuration",
        "token_url": f"{issuer}/ssf/token",
        "https": issuer.startswith("https://"),
        "services": [signals.service_view(ctx, client) for client in clients],
        "adapters": adapters.view(ctx),
        "incidents": [signals.incident_view(ctx, incident) for incident in incidents],
        "open": {row["device_id"]: {"level": row["level"], "incident_id": row["id"]} for row in open_rows},
    }


@router.post("/signals/services")
async def link_service(body: SignalServiceIn, request: Request) -> dict[str, Any]:
    ctx = get_ctx(request)
    email = body.subject_email or services.get_settings(ctx)["owner_email"] or None
    client_id, secret = ssf.create_client(ctx, body.name.strip(), email)
    _audit(request, "signal_service_linked", f"{body.name.strip()} ({client_id})")
    ctx.hub.publish({"type": "signals"})
    issuer = ssf.issuer_for(ctx, str(request.base_url))
    return {
        "client_id": client_id, "client_secret": secret, "issuer": issuer,
        "metadata_url": f"{issuer}/.well-known/ssf-configuration", "token_url": f"{issuer}/ssf/token",
    }


@router.delete("/signals/services/{client_id}")
async def unlink_service(client_id: str, request: Request) -> dict[str, Any]:
    client = _client(request, client_id)
    ssf.revoke_client(get_ctx(request), client_id)
    _audit(request, "signal_service_unlinked", f"{client['name']} ({client_id})")
    get_ctx(request).hub.publish({"type": "signals"})
    return {"ok": True}


@router.post("/signals/services/{client_id}/status")
async def service_status(client_id: str, body: StreamStatusIn, request: Request) -> dict[str, Any]:
    ctx = get_ctx(request)
    client = _client(request, client_id)
    stream = ctx.db.one("SELECT * FROM ssf_streams WHERE client_id = ?", (client_id,))
    if stream is None:
        raise HTTPException(409, "This service hasn't connected yet")
    ssf.set_status(ctx, stream, body.status, "Changed by the owner", notify_receiver=True)
    ssf.schedule_delivery(ctx)
    _audit(request, "signal_stream_status", f"{client['name']} -> {body.status}")
    return signals.service_view(ctx, client)


@router.post("/signals/test")
async def test_signal(body: SignalTestIn, request: Request) -> dict[str, Any]:
    """Send a verification event: a harmless way to check a service is listening."""
    ctx = get_ctx(request)
    query = "SELECT s.*, c.name AS client_name FROM ssf_streams s JOIN ssf_clients c ON c.client_id = s.client_id WHERE c.revoked = 0 AND s.status != 'disabled'"
    params: tuple[Any, ...] = ()
    if body.client_id:
        query += " AND s.client_id = ?"
        params = (body.client_id,)
    sent = 0
    for stream in ctx.db.all(query, params):
        state = "phonehome-test-" + secrets.token_hex(4)
        if ssf.enqueue(ctx, stream, ssf.VERIFICATION, {"state": state}, {"format": "opaque", "id": stream["stream_id"]},
                       target=stream["client_name"]):
            sent += 1
    ssf.schedule_delivery(ctx)
    _audit(request, "signal_test", f"{sent} verification event(s)")
    return {"sent": sent}


@router.put("/signals/adapters/{name}")
async def save_adapter(name: str, body: AdapterIn, request: Request) -> dict[str, Any]:
    if name not in adapters.ADAPTERS:
        raise HTTPException(404, "No such adapter")
    ctx = get_ctx(request)
    try:
        adapters.save(ctx, name, body.enabled, body.config)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from None
    _audit(request, "adapter_saved", f"{name} {'on' if body.enabled else 'off'}")  # never the secrets
    ctx.hub.publish({"type": "signals"})
    return next(item for item in adapters.view(ctx) if item["name"] == name)


@router.post("/signals/adapters/{name}/test")
async def test_adapter(name: str, request: Request) -> dict[str, Any]:
    if name not in adapters.ADAPTERS:
        raise HTTPException(404, "No such adapter")
    try:
        detail = await adapters.test(get_ctx(request), name)
    except adapters.AdapterError as exc:
        return {"ok": False, "detail": exc.detail}
    return {"ok": True, "detail": detail}


@router.post("/devices/{device_id}/report-stolen")
async def report_stolen(device_id: str, request: Request) -> dict[str, Any]:
    """Lost Mode plus the full theft signal: every linked service stops trusting the phone."""
    ctx = get_ctx(request)
    device = _device(request, device_id)
    if device["mode"] != "lost":
        services.set_lost_mode(ctx, device_id, True)
    services.raise_alert(ctx, device, "critical", "lost_mode", "Reported stolen",
                         "Lost Mode is on and linked services are being told to stop trusting the phone.",
                         device["last_lat"], device["last_lon"])
    incident = signals.escalate(ctx, device, "high", "reported_stolen", "Reported stolen by the owner", initiating_entity="user")
    _audit(request, "reported_stolen", f"device {device_id}")
    return {"incident": signals.incident_view(ctx, incident) if incident is not None else None,
            "device": services.device_summary(_device(request, device_id))}


@router.post("/devices/{device_id}/restore-trust")
async def restore_trust(device_id: str, request: Request) -> dict[str, Any]:
    ctx = get_ctx(request)
    device = _device(request, device_id)
    incident = signals.restore_trust(ctx, device, "owner")
    if incident is None:
        raise HTTPException(409, "There's no open theft report for this phone")
    services.raise_alert(ctx, device, "info", "signals", "Trust restored",
                         "Linked services were told you have the phone back. Frozen cards stay frozen until you unfreeze them.")
    _audit(request, "trust_restored", f"device {device_id}")
    return {"incident": signals.incident_view(ctx, incident)}
