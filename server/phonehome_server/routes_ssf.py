"""Shared Signals transmitter API. Used by linked services (SSF receivers), not by the dashboard.

Authentication is OAuth 2.0: a service swaps the client ID and secret the owner gave it for a
short-lived bearer token at /ssf/token (client-credentials grant), then manages its stream with it.
"""

from __future__ import annotations

import base64
import binascii
import json
import sqlite3
from typing import Any
from urllib.parse import parse_qs, unquote_plus

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from fastapi.responses import JSONResponse

from . import services, ssf
from .context import client_ip, get_ctx, user_agent

router = APIRouter()
MAX_BODY = 64 * 1024
REALM = 'Bearer realm="phonehome"'


def _issuer(request: Request) -> str:
    return ssf.issuer_for(get_ctx(request), str(request.base_url))


async def _read_json(request: Request) -> dict[str, Any]:
    body = await request.body()
    if len(body) > MAX_BODY:
        raise HTTPException(413, "Request too large")
    if not body.strip():
        return {}
    try:
        data = json.loads(body)
    except ValueError:
        raise HTTPException(400, "The body must be JSON") from None
    if not isinstance(data, dict):
        raise HTTPException(400, "The body must be a JSON object")
    return data


def bearer(scope: str):  # noqa: ANN201 - returns a FastAPI dependency
    """Require a valid access token with `scope` (ssf.manage includes everything ssf.read allows)."""

    async def dependency(request: Request) -> sqlite3.Row:
        scheme, _, token = request.headers.get("authorization", "").partition(" ")
        if scheme.lower() != "bearer" or not token.strip():
            raise HTTPException(401, "A bearer token is required", headers={"WWW-Authenticate": REALM})
        client = ssf.client_for_token(get_ctx(request), token.strip())
        if client is None:
            raise HTTPException(401, "The token is invalid or has expired",
                                headers={"WWW-Authenticate": f'{REALM}, error="invalid_token"'})
        granted = client["token_scope"].split()
        if scope not in granted and not (scope == "ssf.read" and "ssf.manage" in granted):
            raise HTTPException(403, f"The token doesn't have the {scope} scope",
                                headers={"WWW-Authenticate": f'{REALM}, error="insufficient_scope", scope="{scope}"'})
        return client

    return dependency


def _own_stream(request: Request, client: sqlite3.Row, stream_id: Any) -> sqlite3.Row:
    if not isinstance(stream_id, str) or not stream_id:
        raise HTTPException(400, "stream_id is required")
    stream = ssf.get_stream(get_ctx(request), stream_id[:64])
    if stream is None or stream["client_id"] != client["client_id"]:
        raise HTTPException(404, "No such stream")
    return stream


def _audit(request: Request, client: sqlite3.Row, action: str, detail: str = "") -> None:
    services.audit(get_ctx(request), f"service:{client['name']}"[:60], action, detail, client_ip(request), user_agent(request))


# ---------------------------------------------------------------------------
# Discovery
# ---------------------------------------------------------------------------


@router.get("/.well-known/ssf-configuration")
async def ssf_configuration(request: Request) -> dict[str, Any]:
    return ssf.metadata(_issuer(request))


@router.get("/.well-known/oauth-authorization-server")
async def oauth_configuration(request: Request) -> dict[str, Any]:
    return ssf.oauth_metadata(_issuer(request))


@router.get("/ssf/jwks.json")
async def jwks(request: Request) -> dict[str, Any]:
    return {"keys": [get_ctx(request).set_signer.jwk()]}


# ---------------------------------------------------------------------------
# OAuth 2.0 token endpoint (client-credentials grant, RFC 6749 section 4.4)
# ---------------------------------------------------------------------------


def _token_error(status: int, error: str, description: str, headers: dict[str, str] | None = None) -> JSONResponse:
    return JSONResponse(status_code=status, content={"error": error, "error_description": description},
                        headers={"Cache-Control": "no-store", "Pragma": "no-cache", **(headers or {})})


@router.post("/ssf/token", response_model=None)
async def token(request: Request) -> JSONResponse:
    ctx = get_ctx(request)
    ip = client_ip(request)
    if ctx.token_ip.is_blocked(ip):
        wait = ctx.token_ip.retry_after(ip)
        return _token_error(429, "invalid_request", f"Too many failed attempts. Try again in {wait} seconds.", {"Retry-After": str(wait)})
    raw = await request.body()
    if len(raw) > 8 * 1024 or "application/x-www-form-urlencoded" not in request.headers.get("content-type", ""):
        return _token_error(400, "invalid_request", "Send a form-encoded body (application/x-www-form-urlencoded)")
    try:
        form = parse_qs(raw.decode("utf-8"), keep_blank_values=True, max_num_fields=20, strict_parsing=False)
    except (UnicodeDecodeError, ValueError):
        return _token_error(400, "invalid_request", "The body couldn't be parsed")
    if any(len(values) > 1 for values in form.values()):
        return _token_error(400, "invalid_request", "Each parameter may appear only once")

    def field(name: str) -> str | None:
        values = form.get(name)
        return values[0] if values else None

    client_id, client_secret = field("client_id"), field("client_secret")
    scheme, _, credentials = request.headers.get("authorization", "").partition(" ")
    if scheme.lower() == "basic":
        if client_secret:
            return _token_error(400, "invalid_request", "Use one way of sending client credentials, not two")
        try:
            decoded = base64.b64decode(credentials.strip(), validate=True).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError):
            return _token_error(401, "invalid_client", "Malformed Basic credentials", {"WWW-Authenticate": 'Basic realm="phonehome"'})
        raw_id, _, raw_secret = decoded.partition(":")
        client_id, client_secret = unquote_plus(raw_id), unquote_plus(raw_secret)
    if not client_id or not client_secret:
        return _token_error(401, "invalid_client", "Client authentication is required", {"WWW-Authenticate": 'Basic realm="phonehome"'})
    client = ssf.authenticate_client(ctx, client_id, client_secret)
    if client is None:
        ctx.token_ip.add(ip)
        services.audit(ctx, "anonymous", "ssf_token_failed", f"client {client_id[:40]!r}", ip, user_agent(request))
        return _token_error(401, "invalid_client", "Unknown client or wrong secret", {"WWW-Authenticate": 'Basic realm="phonehome"'})
    if field("grant_type") != "client_credentials":
        return _token_error(400, "unsupported_grant_type", "Only the client_credentials grant is supported")
    requested = (field("scope") or " ".join(ssf.SCOPES)).split()
    if not requested or any(scope not in ssf.SCOPES for scope in requested):
        return _token_error(400, "invalid_scope", "Allowed scopes: ssf.manage ssf.read")
    scope = " ".join(dict.fromkeys(requested))
    access_token = ssf.issue_token(ctx, client["client_id"], scope)
    return JSONResponse(
        {"access_token": access_token, "token_type": "Bearer", "expires_in": ssf.TOKEN_TTL, "scope": scope},  # nosec B105 - token type name, not a secret
        headers={"Cache-Control": "no-store", "Pragma": "no-cache"},
    )


# ---------------------------------------------------------------------------
# Stream management (SSF 1.0 section 8)
# ---------------------------------------------------------------------------


@router.post("/ssf/stream", status_code=201)
async def create_stream(request: Request, client: sqlite3.Row = Depends(bearer("ssf.manage"))) -> dict[str, Any]:
    body = await _read_json(request)
    try:
        stream = ssf.create_stream(get_ctx(request), client, body, _issuer(request))
    except FileExistsError as exc:
        raise HTTPException(409, str(exc)) from None
    except ssf.StreamError as exc:
        raise HTTPException(400, str(exc)) from None
    _audit(request, client, "ssf_stream_created", f"{stream['stream_id']} {stream['delivery_method']}")
    return ssf.stream_config(stream)


@router.get("/ssf/stream", response_model=None)
async def read_stream(request: Request, stream_id: str | None = None,
                      client: sqlite3.Row = Depends(bearer("ssf.read"))) -> dict[str, Any] | JSONResponse:
    if stream_id is None:
        row = get_ctx(request).db.one("SELECT * FROM ssf_streams WHERE client_id = ?", (client["client_id"],))
        return JSONResponse([ssf.stream_config(row)] if row is not None else [])
    return ssf.stream_config(_own_stream(request, client, stream_id))


@router.patch("/ssf/stream")
@router.put("/ssf/stream")
async def update_stream(request: Request, client: sqlite3.Row = Depends(bearer("ssf.manage"))) -> dict[str, Any]:
    body = await _read_json(request)
    stream = _own_stream(request, client, body.get("stream_id"))
    try:
        updated = ssf.update_stream(get_ctx(request), stream, body, replace=request.method == "PUT")
    except ssf.StreamError as exc:
        raise HTTPException(400, str(exc)) from None
    _audit(request, client, "ssf_stream_updated", stream["stream_id"])
    return ssf.stream_config(updated)


@router.delete("/ssf/stream", status_code=204)
async def delete_stream(request: Request, stream_id: str | None = None,
                        client: sqlite3.Row = Depends(bearer("ssf.manage"))) -> Response:
    stream = _own_stream(request, client, stream_id)
    ssf.delete_stream(get_ctx(request), stream["stream_id"])
    _audit(request, client, "ssf_stream_deleted", stream["stream_id"])
    return Response(status_code=204)


def _status_view(stream: sqlite3.Row) -> dict[str, Any]:
    view: dict[str, Any] = {"stream_id": stream["stream_id"], "status": stream["status"]}
    if stream["status_reason"]:
        view["reason"] = stream["status_reason"]
    return view


@router.get("/ssf/status")
async def read_status(request: Request, stream_id: str | None = None,
                      client: sqlite3.Row = Depends(bearer("ssf.read"))) -> dict[str, Any]:
    return _status_view(_own_stream(request, client, stream_id))


@router.post("/ssf/status")
async def update_status(request: Request, client: sqlite3.Row = Depends(bearer("ssf.manage"))) -> dict[str, Any]:
    body = await _read_json(request)
    stream = _own_stream(request, client, body.get("stream_id"))
    reason = body.get("reason")
    if reason is not None and (not isinstance(reason, str) or len(reason) > 200):
        raise HTTPException(400, "reason must be a string of at most 200 characters")
    try:
        updated = ssf.set_status(get_ctx(request), stream, str(body.get("status")), reason)
    except ssf.StreamError as exc:
        raise HTTPException(400, str(exc)) from None
    _audit(request, client, "ssf_status_changed", f"{stream['stream_id']} -> {updated['status']}")
    if updated["status"] == "enabled":
        ssf.schedule_delivery(get_ctx(request))  # release anything held while paused
    return _status_view(updated)


@router.post("/ssf/verify", status_code=204)
async def verify(request: Request, client: sqlite3.Row = Depends(bearer("ssf.manage"))) -> Response:
    body = await _read_json(request)
    stream = _own_stream(request, client, body.get("stream_id"))
    state = body.get("state")
    if state is not None and (not isinstance(state, str) or len(state) > 512):
        raise HTTPException(400, "state must be a string of at most 512 characters")
    ctx = get_ctx(request)
    wait = ssf.request_verification(ctx, stream, state)
    if wait:
        raise HTTPException(429, "Verification was requested too recently", headers={"Retry-After": str(wait)})
    ssf.schedule_delivery(ctx)
    return Response(status_code=204)


# ---------------------------------------------------------------------------
# Poll delivery (RFC 8936)
# ---------------------------------------------------------------------------


@router.post("/ssf/poll/{stream_id}")
async def poll(stream_id: str, request: Request, client: sqlite3.Row = Depends(bearer("ssf.read"))) -> dict[str, Any]:
    stream = _own_stream(request, client, stream_id)
    if stream["delivery_method"] != ssf.POLL:
        raise HTTPException(400, "This stream uses push delivery")
    body = await _read_json(request)
    try:
        return await ssf.poll(get_ctx(request), stream, body)
    except ssf.StreamError as exc:
        raise HTTPException(400, str(exc)) from None
