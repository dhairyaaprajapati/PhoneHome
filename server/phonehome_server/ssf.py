"""OpenID Shared Signals Framework (SSF 1.0) transmitter.

When your phone is stolen, PhoneHome tells every linked service in the same standard language that
Google Workspace, Okta, SailPoint and Keycloak use inside companies ("revoke this person's sessions
now"), so any service that implements the CAEP Interoperability Profile can listen to your phone.

Implemented here (the policy of *what* to say lives in signals.py):

* Transmitter Configuration Metadata at /.well-known/ssf-configuration (SSF 1.0 section 7)
* An OAuth 2.0 client-credentials token endpoint with the ssf.manage and ssf.read scopes (CAEP interop 2.7)
* Stream management: create, read, update, replace, delete, status and verification (SSF section 8)
* Security Event Tokens (RFC 8417) signed RS256 with the key published at jwks_uri (CAEP interop 2.6)
* Push delivery (RFC 8935) with ordered retries, and poll delivery with long-polling and acks (RFC 8936)
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import ipaddress
import json
import logging
import secrets
import sqlite3
import time
import uuid
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit

import httpx
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from .security import hash_token, now, write_private_file

if TYPE_CHECKING:
    from .context import Context

log = logging.getLogger("phonehome")

PUSH = "urn:ietf:rfc:8935"
POLL = "urn:ietf:rfc:8936"
CAEP = "https://schemas.openid.net/secevent/caep/event-type/"
SESSION_REVOKED = CAEP + "session-revoked"
CREDENTIAL_CHANGE = CAEP + "credential-change"
DEVICE_COMPLIANCE_CHANGE = CAEP + "device-compliance-change"
RISK_LEVEL_CHANGE = CAEP + "risk-level-change"
VERIFICATION = "https://schemas.openid.net/secevent/ssf/event-type/verification"
STREAM_UPDATED = "https://schemas.openid.net/secevent/ssf/event-type/stream-updated"
EVENTS_SUPPORTED = [SESSION_REVOKED, CREDENTIAL_CHANGE, DEVICE_COMPLIANCE_CHANGE, RISK_LEVEL_CHANGE]
CONTROL_EVENTS = (VERIFICATION, STREAM_UPDATED)  # always delivered, never held back by a paused stream

SCOPES = ("ssf.manage", "ssf.read")
TOKEN_TTL = 30 * 60                 # CAEP interop: access tokens live no longer than 60 minutes
MIN_VERIFICATION_INTERVAL = 15      # seconds between verification requests for one stream
RETRY_DELAYS = (2, 10, 30, 120, 600, 1800, 3600, 7200)  # push retries, then the delivery is marked failed
POLL_REDELIVER_AFTER = 60           # a polled SET that wasn't acknowledged is offered again after this
POLL_MAX_WAIT = 25                  # long-poll: how long a poll request waits for new SETs
STREAM_STATUSES = ("enabled", "paused", "disabled")
PENDING_STATES = ("pending", "held", "sent")


class StreamError(ValueError):
    """A receiver sent a stream configuration we can't accept (answered with HTTP 400)."""


# ---------------------------------------------------------------------------
# Keys and Security Event Tokens
# ---------------------------------------------------------------------------


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _uint_b64(value: int) -> str:
    return b64url(value.to_bytes((value.bit_length() + 7) // 8, "big"))


def _compact_json(obj: Any) -> bytes:
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


class SetSigner:
    """RS256 signing key for SETs. The CAEP interop profile requires RS256 with at least 2048 bits.

    Deliberately separate from the device-protocol key: one key, one job.
    """

    def __init__(self, path: Path) -> None:
        if path.exists():
            key = serialization.load_pem_private_key(path.read_bytes(), password=None)
            if not isinstance(key, rsa.RSAPrivateKey) or key.key_size < 2048:
                raise ValueError(f"{path} is not an RSA key of at least 2048 bits")
        else:
            key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
            write_private_file(path, pem)
        self._key = key
        numbers = key.public_key().public_numbers()
        self._public = {"kty": "RSA", "n": _uint_b64(numbers.n), "e": _uint_b64(numbers.e)}
        # RFC 7638 thumbprint: the required members, sorted, no whitespace.
        canonical = json.dumps({"e": self._public["e"], "kty": "RSA", "n": self._public["n"]}, separators=(",", ":"), sort_keys=True)
        self.kid = b64url(hashlib.sha256(canonical.encode("ascii")).digest())

    def jwk(self) -> dict[str, str]:
        return {**self._public, "kid": self.kid, "use": "sig", "alg": "RS256"}

    def sign(self, payload: dict[str, Any]) -> str:
        header = {"alg": "RS256", "typ": "secevent+jwt", "kid": self.kid}
        signing_input = b64url(_compact_json(header)) + "." + b64url(_compact_json(payload))
        signature = self._key.sign(signing_input.encode("ascii"), padding.PKCS1v15(), hashes.SHA256())
        return signing_input + "." + b64url(signature)


# ---------------------------------------------------------------------------
# Issuer and metadata
# ---------------------------------------------------------------------------


def issuer_for(ctx: Context, request_base: str | None = None) -> str:
    """The issuer is the public address of this server (PHONEHOME_PUBLIC_URL), or the address it was reached on."""
    if ctx.settings.public_url:
        return ctx.settings.public_url
    if request_base:
        return request_base.rstrip("/")
    return f"http://{ctx.settings.host}:{ctx.settings.port}"


def metadata(issuer: str) -> dict[str, Any]:
    return {
        "spec_version": "1_0",
        "issuer": issuer,
        "jwks_uri": f"{issuer}/ssf/jwks.json",
        "delivery_methods_supported": [PUSH, POLL],
        "configuration_endpoint": f"{issuer}/ssf/stream",
        "status_endpoint": f"{issuer}/ssf/status",
        "verification_endpoint": f"{issuer}/ssf/verify",
        "authorization_schemes": [{"spec_urn": "urn:ietf:rfc:6749"}],
        "default_subjects": "ALL",
    }


def oauth_metadata(issuer: str) -> dict[str, Any]:
    """RFC 8414 authorization server metadata, so receivers can find the token endpoint."""
    return {
        "issuer": issuer,
        "token_endpoint": f"{issuer}/ssf/token",
        "grant_types_supported": ["client_credentials"],
        "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post"],
        "scopes_supported": list(SCOPES),
        "response_types_supported": [],
    }


# ---------------------------------------------------------------------------
# Linked services (OAuth clients) and access tokens
# ---------------------------------------------------------------------------


def create_client(ctx: Context, name: str, subject_email: str | None) -> tuple[str, str]:
    """Returns (client_id, client_secret). The secret is shown to the owner once and stored only as a hash."""
    client_id = "phc_" + secrets.token_hex(12)
    secret = secrets.token_urlsafe(32)
    ctx.db.run(
        "INSERT INTO ssf_clients (client_id, secret_hash, name, subject_email, pairwise_sub, created_at) VALUES (?, ?, ?, ?, ?, ?)",
        (client_id, hash_token(secret), name, subject_email or None, secrets.token_hex(16), now()),
    )
    return client_id, secret


_DUMMY_SECRET_HASH = hash_token("not-a-real-client-secret")


def authenticate_client(ctx: Context, client_id: str, secret: str) -> sqlite3.Row | None:
    row = ctx.db.one("SELECT * FROM ssf_clients WHERE client_id = ? AND revoked = 0", (client_id[:64],))
    expected = row["secret_hash"] if row is not None else _DUMMY_SECRET_HASH
    matches = hmac.compare_digest(expected, hash_token(secret))
    return row if row is not None and matches else None


def issue_token(ctx: Context, client_id: str, scope: str) -> str:
    token = secrets.token_urlsafe(32)
    ctx.db.run(
        "INSERT INTO ssf_tokens (token_hash, client_id, scope, expires_at) VALUES (?, ?, ?, ?)",
        (hash_token(token), client_id, scope, now() + TOKEN_TTL),
    )
    return token


def client_for_token(ctx: Context, token: str) -> sqlite3.Row | None:
    return ctx.db.one(
        "SELECT c.*, t.scope AS token_scope FROM ssf_tokens t JOIN ssf_clients c ON c.client_id = t.client_id"
        " WHERE t.token_hash = ? AND t.expires_at > ? AND c.revoked = 0",
        (hash_token(token), now()),
    )


def revoke_client(ctx: Context, client_id: str) -> None:
    with ctx.db.tx() as c:
        c.execute("UPDATE ssf_clients SET revoked = 1 WHERE client_id = ?", (client_id,))
        c.execute("DELETE FROM ssf_tokens WHERE client_id = ?", (client_id,))
        streams = [r["stream_id"] for r in c.execute("SELECT stream_id FROM ssf_streams WHERE client_id = ?", (client_id,))]
        for stream_id in streams:
            c.execute(
                "UPDATE signal_deliveries SET status = 'dropped', detail = 'Service unlinked' WHERE stream_id = ? AND status IN ('pending', 'held', 'sent')",
                (stream_id,),
            )
        c.execute("DELETE FROM ssf_streams WHERE client_id = ?", (client_id,))


def subject_for(client: sqlite3.Row, issuer: str) -> dict[str, str]:
    """How this service knows you: your email there, or a pairwise identifier unique to that service."""
    if client["subject_email"]:
        return {"format": "email", "email": client["subject_email"]}
    return {"format": "iss_sub", "iss": issuer, "sub": client["pairwise_sub"]}


# ---------------------------------------------------------------------------
# Streams
# ---------------------------------------------------------------------------


def events_delivered(requested: list[str]) -> list[str]:
    return [event for event in EVENTS_SUPPORTED if event in requested]


def stream_config(row: sqlite3.Row) -> dict[str, Any]:
    requested = json.loads(row["events_requested"])
    config: dict[str, Any] = {
        "stream_id": row["stream_id"],
        "iss": row["iss"],
        "aud": row["aud"],
        # The authorization_header the receiver gave us is a secret of theirs: never echoed back.
        "delivery": {"method": row["delivery_method"], "endpoint_url": row["endpoint_url"]},
        "events_supported": EVENTS_SUPPORTED,
        "events_requested": requested,
        "events_delivered": events_delivered(requested),
        "min_verification_interval": MIN_VERIFICATION_INTERVAL,
    }
    if row["description"]:
        config["description"] = row["description"]
    return config


def _is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host.strip("[]")).is_loopback
    except ValueError:
        return False


def check_push_url(url: Any, allow_http: bool) -> str:
    if not isinstance(url, str) or not url or len(url) > 2000:
        raise StreamError("delivery.endpoint_url is required for push delivery")
    parts = urlsplit(url)
    if parts.username or parts.password or parts.fragment:
        raise StreamError("delivery.endpoint_url must not contain credentials or a fragment")
    if parts.scheme == "https" and parts.hostname:
        return url
    if parts.scheme == "http" and parts.hostname and (allow_http or _is_loopback(parts.hostname)):
        return url  # plain http only for a receiver on this machine (demos), or when explicitly allowed
    raise StreamError("delivery.endpoint_url must be an https:// URL")


def parse_receiver_config(body: dict[str, Any], issuer: str, stream_id: str, allow_http: bool) -> dict[str, Any]:
    """Validate the receiver-supplied part of a stream configuration (SSF 8.1.1)."""
    delivery = body.get("delivery")
    if delivery is None:
        delivery = {"method": POLL}  # SSF: no delivery means poll, and we choose the URL
    if not isinstance(delivery, dict):
        raise StreamError("delivery must be an object")
    method = delivery.get("method", POLL)
    if method == PUSH:
        endpoint_url = check_push_url(delivery.get("endpoint_url"), allow_http)
        auth_header = delivery.get("authorization_header")
        if auth_header is not None and (not isinstance(auth_header, str) or len(auth_header) > 2048 or any(ch in auth_header for ch in "\r\n")):
            raise StreamError("delivery.authorization_header must be a single-line string")
    elif method == POLL:
        endpoint_url, auth_header = f"{issuer}/ssf/poll/{stream_id}", None
    else:
        raise StreamError(f"delivery.method must be {PUSH} or {POLL}")

    requested = body.get("events_requested")
    if requested is None:
        requested = list(EVENTS_SUPPORTED)
    if not isinstance(requested, list) or len(requested) > 50 or not all(isinstance(e, str) and 0 < len(e) <= 300 for e in requested):
        raise StreamError("events_requested must be a list of event type URIs")
    description = body.get("description")
    if description is not None and (not isinstance(description, str) or len(description) > 200):
        raise StreamError("description must be a string of at most 200 characters")
    return {
        "delivery_method": method, "endpoint_url": endpoint_url, "auth_header": auth_header,
        "events_requested": json.dumps(list(dict.fromkeys(requested))), "description": description,
    }


def create_stream(ctx: Context, client: sqlite3.Row, body: dict[str, Any], issuer: str) -> sqlite3.Row:
    if ctx.db.one("SELECT 1 FROM ssf_streams WHERE client_id = ?", (client["client_id"],)):
        raise FileExistsError("This service already has a stream. Read, update or delete it instead.")
    stream_id = "phs_" + secrets.token_hex(12)
    config = parse_receiver_config(body, issuer, stream_id, ctx.settings.ssf_allow_http)
    t = now()
    ctx.db.run(
        "INSERT INTO ssf_streams (stream_id, client_id, iss, aud, delivery_method, endpoint_url, auth_header,"
        " events_requested, description, status, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'enabled', ?, ?)",
        (stream_id, client["client_id"], issuer, client["client_id"], config["delivery_method"], config["endpoint_url"],
         config["auth_header"], config["events_requested"], config["description"], t, t),
    )
    ctx.hub.publish({"type": "signals"})
    return get_stream(ctx, stream_id)  # type: ignore[return-value]


def update_stream(ctx: Context, stream: sqlite3.Row, body: dict[str, Any], replace: bool) -> sqlite3.Row:
    """PATCH changes only what is given; PUT replaces every receiver-supplied property."""
    current: dict[str, Any] = {
        "delivery": {"method": stream["delivery_method"], "endpoint_url": stream["endpoint_url"],
                     **({"authorization_header": stream["auth_header"]} if stream["auth_header"] else {})},
        "events_requested": json.loads(stream["events_requested"]),
        "description": stream["description"],
    }
    merged = {key: body.get(key) for key in ("delivery", "events_requested", "description")} if replace else {**current, **{
        key: body[key] for key in ("delivery", "events_requested", "description") if key in body}}
    config = parse_receiver_config(merged, stream["iss"], stream["stream_id"], ctx.settings.ssf_allow_http)
    ctx.db.run(
        "UPDATE ssf_streams SET delivery_method = ?, endpoint_url = ?, auth_header = ?, events_requested = ?, description = ?,"
        " updated_at = ? WHERE stream_id = ?",
        (config["delivery_method"], config["endpoint_url"], config["auth_header"], config["events_requested"],
         config["description"], now(), stream["stream_id"]),
    )
    return get_stream(ctx, stream["stream_id"])  # type: ignore[return-value]


def get_stream(ctx: Context, stream_id: str) -> sqlite3.Row | None:
    return ctx.db.one("SELECT * FROM ssf_streams WHERE stream_id = ?", (stream_id,))


def delete_stream(ctx: Context, stream_id: str) -> None:
    with ctx.db.tx() as c:
        c.execute(
            "UPDATE signal_deliveries SET status = 'dropped', detail = 'Stream deleted' WHERE stream_id = ? AND status IN ('pending', 'held', 'sent')",
            (stream_id,),
        )
        c.execute("DELETE FROM ssf_streams WHERE stream_id = ?", (stream_id,))
    ctx.hub.publish({"type": "signals"})


def set_status(ctx: Context, stream: sqlite3.Row, status: str, reason: str | None, notify_receiver: bool = False) -> sqlite3.Row:
    if status not in STREAM_STATUSES:
        raise StreamError("status must be enabled, paused or disabled")
    if notify_receiver and status != stream["status"]:
        # Tell the receiver before a disabled stream stops carrying anything.
        body: dict[str, Any] = {"status": status}
        if reason:
            body["reason"] = reason
        enqueue(ctx, stream, STREAM_UPDATED, body, {"format": "opaque", "id": stream["stream_id"]}, target=_target_name(ctx, stream))
    with ctx.db.tx() as c:
        c.execute("UPDATE ssf_streams SET status = ?, status_reason = ?, updated_at = ? WHERE stream_id = ?",
                  (status, reason, now(), stream["stream_id"]))
        if status == "enabled":
            c.execute("UPDATE signal_deliveries SET status = 'pending', next_attempt = ? WHERE stream_id = ? AND status = 'held'",
                      (time.time(), stream["stream_id"]))
        elif status == "disabled":
            c.execute(
                "UPDATE signal_deliveries SET status = 'dropped', detail = 'Stream disabled' WHERE stream_id = ? AND status IN ('pending', 'held', 'sent')"
                " AND event_type != ?",
                (stream["stream_id"], STREAM_UPDATED),
            )
    ctx.hub.wake_stream(stream["stream_id"])
    ctx.hub.publish({"type": "signals"})
    return get_stream(ctx, stream["stream_id"])  # type: ignore[return-value]


def request_verification(ctx: Context, stream: sqlite3.Row, state: str | None) -> int:
    """Returns 0 when queued, or the number of seconds to wait before asking again."""
    t = time.time()
    last = stream["last_verify_request"] or 0
    if t - last < MIN_VERIFICATION_INTERVAL:
        return int(MIN_VERIFICATION_INTERVAL - (t - last)) + 1
    ctx.db.run("UPDATE ssf_streams SET last_verify_request = ? WHERE stream_id = ?", (t, stream["stream_id"]))
    event: dict[str, Any] = {"state": state} if state else {}
    enqueue(ctx, stream, VERIFICATION, event, {"format": "opaque", "id": stream["stream_id"]}, target=_target_name(ctx, stream))
    return 0


def _target_name(ctx: Context, stream: sqlite3.Row) -> str:
    row = ctx.db.one("SELECT name FROM ssf_clients WHERE client_id = ?", (stream["client_id"],))
    return row["name"] if row else stream["client_id"]


# ---------------------------------------------------------------------------
# Queueing SETs
# ---------------------------------------------------------------------------


def enqueue(
    ctx: Context, stream: sqlite3.Row, event_type: str, event: dict[str, Any], sub_id: dict[str, str], *,
    target: str, txn: str | None = None, incident_id: int | None = None,
) -> str | None:
    """Sign one SET for one stream and queue it. Returns its jti, or None if the stream doesn't want it."""
    if stream["status"] == "disabled" and event_type != STREAM_UPDATED:
        return None
    if event_type not in CONTROL_EVENTS and event_type not in events_delivered(json.loads(stream["events_requested"])):
        return None
    jti = uuid.uuid4().hex
    payload: dict[str, Any] = {
        "iss": stream["iss"], "jti": jti, "iat": now(), "aud": stream["aud"],
        "sub_id": sub_id, "events": {event_type: event},  # one event per SET, as the interop profile requires
    }
    if txn:
        payload["txn"] = txn  # the same for every SET about one theft, so receivers can tie them together
    token = ctx.set_signer.sign(payload)
    held = stream["status"] == "paused" and event_type not in CONTROL_EVENTS
    t = time.time()
    ctx.db.run(
        "INSERT INTO signal_deliveries (incident_id, stream_id, target, kind, event_type, jti, payload, status, created_at, next_attempt)"
        " VALUES (?, ?, ?, 'set', ?, ?, ?, ?, ?, ?)",
        (incident_id, stream["stream_id"], target, event_type, jti, token, "held" if held else "pending", t, t),
    )
    if stream["delivery_method"] == POLL:
        ctx.hub.wake_stream(stream["stream_id"])
    return jti


def schedule_delivery(ctx: Context) -> None:
    """Start pushing straight away (callers are usually request handlers running in the event loop)."""
    ctx.signal_wanted = True
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:  # outside the event loop (a script): the monitor loop delivers soon anyway
        return
    task = loop.create_task(deliver_due(ctx))
    ctx.background.add(task)
    task.add_done_callback(ctx.background.discard)


# ---------------------------------------------------------------------------
# Push delivery (RFC 8935) and adapter actions
# ---------------------------------------------------------------------------


async def deliver_due(ctx: Context) -> None:
    """Deliver every due push SET and adapter action. One run at a time; a request during a run re-runs it."""
    ctx.signal_wanted = True
    lock = ctx.signal_lock()
    if lock.locked():
        return
    async with lock:
        while ctx.signal_wanted:
            ctx.signal_wanted = False
            rows = ctx.db.all(
                "SELECT d.*, s.endpoint_url, s.auth_header FROM signal_deliveries d"
                " LEFT JOIN ssf_streams s ON s.stream_id = d.stream_id"
                " WHERE d.status = 'pending' AND d.next_attempt <= ? AND (d.kind = 'adapter' OR s.delivery_method = ?)"
                " ORDER BY d.id",
                (time.time(), PUSH),
            )
            if not rows:
                continue
            groups: dict[str, list[sqlite3.Row]] = {}
            for row in rows:  # SETs for one stream go in order; streams and adapters run in parallel
                groups.setdefault(row["stream_id"] or f"adapter-{row['id']}", []).append(row)
            async with httpx.AsyncClient(transport=ctx.http_transport, timeout=httpx.Timeout(10.0), follow_redirects=False) as client:
                await asyncio.gather(*(_deliver_group(ctx, client, group) for group in groups.values()))


async def _deliver_group(ctx: Context, client: httpx.AsyncClient, rows: list[sqlite3.Row]) -> None:
    for row in rows:
        if row["kind"] == "adapter":
            from . import adapters  # local import: adapters builds on this module

            await adapters.run_delivery(ctx, client, row)
            continue
        if not await _push(ctx, client, row):
            return  # the rest of this stream waits for the failed SET, so order is kept


async def _push(ctx: Context, client: httpx.AsyncClient, row: sqlite3.Row) -> bool:
    headers = {"Content-Type": "application/secevent+jwt", "Accept": "application/json"}
    if row["auth_header"]:
        headers["Authorization"] = row["auth_header"]
    attempts = row["attempts"] + 1
    try:
        response = await client.post(row["endpoint_url"], content=row["payload"].encode("ascii"), headers=headers)
    except httpx.HTTPError as exc:
        retry_later(ctx, row, attempts, f"Couldn't reach the service ({type(exc).__name__})")
        return False
    if response.status_code in (200, 202, 204):  # RFC 8935 says 202 Accepted; be lenient with other 2xx
        finish(ctx, row, "delivered", attempts, f"Accepted (HTTP {response.status_code})")
        return True
    detail = _receiver_error(response)
    if 400 <= response.status_code < 500 and response.status_code not in (408, 429):
        finish(ctx, row, "failed", attempts, detail)  # the receiver refused this SET: retrying won't change that
        return True  # don't block the rest of the stream behind a SET the receiver will never take
    retry_later(ctx, row, attempts, detail)
    return False


def _receiver_error(response: httpx.Response) -> str:
    try:
        body = response.json()
        if isinstance(body, dict) and body.get("err"):
            return f"Refused: {str(body['err'])[:60]} {str(body.get('description') or '')[:200]}".strip()
    except ValueError:
        pass
    return f"HTTP {response.status_code}"


def retry_later(ctx: Context, row: sqlite3.Row, attempts: int, detail: str) -> None:
    if attempts > len(RETRY_DELAYS):
        finish(ctx, row, "failed", attempts, f"Gave up after {attempts} attempts. Last error: {detail}")
        return
    next_at = time.time() + RETRY_DELAYS[attempts - 1]
    with ctx.db.tx() as c:
        c.execute("UPDATE signal_deliveries SET attempts = ?, next_attempt = ?, detail = ? WHERE id = ?", (attempts, next_at, detail[:300], row["id"]))
        if row["stream_id"]:  # keep later SETs for the same stream behind this one
            c.execute(
                "UPDATE signal_deliveries SET next_attempt = MAX(next_attempt, ?) WHERE stream_id = ? AND status = 'pending' AND id > ?",
                (next_at, row["stream_id"], row["id"]),
            )
    ctx.hub.publish({"type": "signals"})


def finish(ctx: Context, row: sqlite3.Row, status: str, attempts: int, detail: str) -> None:
    t = time.time()
    ctx.db.run("UPDATE signal_deliveries SET status = ?, attempts = ?, done_at = ?, detail = ? WHERE id = ?",
               (status, attempts, t, detail[:300], row["id"]))
    if row["event_type"] == VERIFICATION and status in ("delivered", "acked") and row["stream_id"]:
        ctx.db.run("UPDATE ssf_streams SET verified_at = ? WHERE stream_id = ?", (t, row["stream_id"]))
    _after_delivery(ctx, row["incident_id"])


def _after_delivery(ctx: Context, incident_id: int | None) -> None:
    if incident_id:
        from . import signals  # local import: signals builds on this module

        signals.check_contained(ctx, incident_id)
    ctx.hub.publish({"type": "signals"})


# ---------------------------------------------------------------------------
# Poll delivery (RFC 8936)
# ---------------------------------------------------------------------------


def _take_for_poll(ctx: Context, stream_id: str, limit: int) -> dict[str, str]:
    t = time.time()
    with ctx.db.tx() as c:
        rows = c.execute(
            "SELECT id, jti, payload FROM signal_deliveries WHERE stream_id = ? AND kind = 'set'"
            " AND (status = 'pending' OR (status = 'sent' AND next_attempt <= ?)) ORDER BY id LIMIT ?",
            (stream_id, t, limit),
        ).fetchall()
        for row in rows:
            c.execute("UPDATE signal_deliveries SET status = 'sent', attempts = attempts + 1, next_attempt = ? WHERE id = ?",
                      (t + POLL_REDELIVER_AFTER, row["id"]))
    return {row["jti"]: row["payload"] for row in rows}


def _waiting(ctx: Context, stream_id: str) -> bool:
    return ctx.db.one(
        "SELECT 1 FROM signal_deliveries WHERE stream_id = ? AND kind = 'set' AND (status = 'pending' OR (status = 'sent' AND next_attempt <= ?))",
        (stream_id, time.time()),
    ) is not None


def _parse_poll(body: dict[str, Any]) -> tuple[list[str], dict[str, Any], int, bool]:
    acks = body.get("ack", [])
    errs = body.get("setErrs", {})
    if not isinstance(acks, list) or not all(isinstance(j, str) for j in acks) or len(acks) > 1000:
        raise StreamError("ack must be a list of jti strings")
    if not isinstance(errs, dict) or len(errs) > 1000:
        raise StreamError("setErrs must be an object keyed by jti")
    max_events = body.get("maxEvents", 50)
    if not isinstance(max_events, int) or isinstance(max_events, bool) or max_events < 0:
        raise StreamError("maxEvents must be a non-negative integer")
    return_immediately = body.get("returnImmediately", False)
    if not isinstance(return_immediately, bool):
        raise StreamError("returnImmediately must be true or false")
    return acks, errs, min(max_events, 100), return_immediately


async def poll(ctx: Context, stream: sqlite3.Row, body: dict[str, Any]) -> dict[str, Any]:
    acks, errs, max_events, return_immediately = _parse_poll(body)
    stream_id = stream["stream_id"]
    for jti in acks:
        row = ctx.db.one("SELECT * FROM signal_deliveries WHERE stream_id = ? AND jti = ? AND status IN ('pending', 'sent')", (stream_id, jti))
        if row is not None:
            finish(ctx, row, "acked", row["attempts"], "Acknowledged by the service")
    for jti, err in errs.items():
        row = ctx.db.one("SELECT * FROM signal_deliveries WHERE stream_id = ? AND jti = ? AND status IN ('pending', 'sent')", (stream_id, str(jti)))
        if row is not None:
            description = err.get("description", "") if isinstance(err, dict) else ""
            code = err.get("err", "error") if isinstance(err, dict) else "error"
            finish(ctx, row, "failed", row["attempts"], f"Refused: {str(code)[:60]} {str(description)[:200]}".strip())

    if max_events == 0:
        return {"sets": {}, "moreAvailable": _waiting(ctx, stream_id)}
    sets = _take_for_poll(ctx, stream_id, max_events)
    if not sets and not return_immediately:
        wake = ctx.hub.stream_event(stream_id)
        wake.clear()
        sets = _take_for_poll(ctx, stream_id, max_events)  # check again after clearing, so nothing slips past
        if not sets:
            try:
                await asyncio.wait_for(wake.wait(), timeout=POLL_MAX_WAIT)
            except asyncio.TimeoutError:
                pass
            current = get_stream(ctx, stream_id)
            if current is not None:
                sets = _take_for_poll(ctx, stream_id, max_events)
    if sets:
        ctx.hub.publish({"type": "signals"})
    return {"sets": sets, "moreAvailable": _waiting(ctx, stream_id)}


# ---------------------------------------------------------------------------
# Housekeeping
# ---------------------------------------------------------------------------


def purge(ctx: Context, retention_seconds: int) -> None:
    t = time.time()
    with ctx.db.tx() as c:
        c.execute("DELETE FROM ssf_tokens WHERE expires_at < ?", (now(),))
        c.execute("DELETE FROM signal_deliveries WHERE created_at < ? AND status NOT IN ('pending', 'held', 'sent')", (t - retention_seconds,))
        c.execute("DELETE FROM incidents WHERE closed_at IS NOT NULL AND closed_at < ?", (t - retention_seconds,))
