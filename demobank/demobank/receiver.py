"""The Shared Signals receiver inside Demo Bank: connect to PhoneHome, verify SETs, act on them.

Written independently of the PhoneHome server code, from the specifications (SSF 1.0, CAEP 1.0,
RFC 8417, RFC 8935, RFC 8936), so it doubles as an interoperability check of the transmitter.
"""

from __future__ import annotations

import asyncio
import base64
import json
import logging
import secrets
import time
from collections import OrderedDict, deque
from dataclasses import dataclass
from typing import Any

import httpx
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicNumbers

from .bank import Bank

log = logging.getLogger("demobank")

PUSH = "urn:ietf:rfc:8935"
POLL = "urn:ietf:rfc:8936"
CAEP = "https://schemas.openid.net/secevent/caep/event-type/"
SESSION_REVOKED = CAEP + "session-revoked"
CREDENTIAL_CHANGE = CAEP + "credential-change"
DEVICE_COMPLIANCE_CHANGE = CAEP + "device-compliance-change"
RISK_LEVEL_CHANGE = CAEP + "risk-level-change"
VERIFICATION = "https://schemas.openid.net/secevent/ssf/event-type/verification"
STREAM_UPDATED = "https://schemas.openid.net/secevent/ssf/event-type/stream-updated"
WANTED = [SESSION_REVOKED, CREDENTIAL_CHANGE, DEVICE_COMPLIANCE_CHANGE, RISK_LEVEL_CHANGE]
MAX_SET_AGE = 24 * 3600   # SETs may arrive late after retries, but not days late
MAX_CLOCK_SKEW = 120


class SetError(Exception):
    """Maps onto the RFC 8935 error codes returned to the transmitter."""

    def __init__(self, err: str, description: str, status: int = 400) -> None:
        super().__init__(description)
        self.err = err
        self.description = description
        self.status = status


class ReceiverError(Exception):
    pass


@dataclass
class ReceiverConfig:
    transmitter: str            # e.g. http://127.0.0.1:8000, the PhoneHome server
    client_id: str
    client_secret: str
    public_url: str             # where this bank is reachable, for push delivery
    delivery: str = "push"      # push | poll


def _b64d(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def _rsa_key(jwk: dict[str, Any]) -> rsa.RSAPublicKey:
    return RSAPublicNumbers(int.from_bytes(_b64d(jwk["e"]), "big"), int.from_bytes(_b64d(jwk["n"]), "big")).public_key()


class Receiver:
    def __init__(self, config: ReceiverConfig | None, bank: Bank, transport: httpx.AsyncBaseTransport | None = None) -> None:
        self.config = config
        self.bank = bank
        self.transport = transport
        self.metadata: dict[str, Any] | None = None
        self.keys: dict[str, rsa.RSAPublicKey] = {}
        self.stream_id: str | None = None
        self.audience: str | None = None
        self.push_secret = secrets.token_urlsafe(32)
        self.verify_state: str | None = None
        self.verified_at: float | None = None
        self.status = "not connected"
        self.error: str | None = None
        self.seen: OrderedDict[str, float] = OrderedDict()
        self.log: deque[dict[str, Any]] = deque(maxlen=200)
        self._token: str | None = None
        self._poll_url: str | None = None
        self._poll_task: asyncio.Task[None] | None = None
        self._acks: list[str] = []

    # -- connecting --------------------------------------------------------------

    def _client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(transport=self.transport, timeout=httpx.Timeout(10.0, read=40.0), follow_redirects=False)

    async def connect(self) -> None:
        if self.config is None:
            raise ReceiverError("No PhoneHome credentials configured. Start Demo Bank with --client-id and --client-secret.")
        cfg = self.config
        transmitter = cfg.transmitter.rstrip("/")
        self.status, self.error = "connecting", None
        try:
            async with self._client() as http:
                meta = (await http.get(f"{transmitter}/.well-known/ssf-configuration")).raise_for_status().json()
                if str(meta.get("issuer", "")).rstrip("/") != transmitter:
                    raise ReceiverError(f"Issuer mismatch: expected {transmitter}, got {meta.get('issuer')}")
                self.metadata = meta
                await self._load_keys(http)
                token = await self._get_token(http)
                headers = {"Authorization": f"Bearer {token}"}
                body: dict[str, Any] = {"events_requested": WANTED, "description": "Demo Bank fraud desk"}
                if cfg.delivery == "push":
                    body["delivery"] = {"method": PUSH, "endpoint_url": f"{cfg.public_url.rstrip('/')}/ssf/events",
                                        "authorization_header": f"Bearer {self.push_secret}"}
                else:
                    body["delivery"] = {"method": POLL}
                existing = (await http.get(meta["configuration_endpoint"], headers=headers)).raise_for_status().json()
                if existing:
                    stream = (await http.patch(meta["configuration_endpoint"], headers=headers,
                                               json={"stream_id": existing[0]["stream_id"], **body})).raise_for_status().json()
                else:
                    stream = (await http.post(meta["configuration_endpoint"], headers=headers, json=body)).raise_for_status().json()
                self.stream_id, self.audience = stream["stream_id"], stream["aud"]
                self._poll_url = stream["delivery"]["endpoint_url"]
                self.verify_state = secrets.token_hex(8)
                self.verified_at = None
                response = await http.post(meta["verification_endpoint"], headers=headers,
                                           json={"stream_id": self.stream_id, "state": self.verify_state})
                if response.status_code not in (204, 429):
                    response.raise_for_status()
        except (httpx.HTTPError, KeyError, ValueError, ReceiverError) as exc:
            self.status, self.error = "error", str(exc) or type(exc).__name__
            raise ReceiverError(self.error) from exc
        self.status = "connected"
        self._note("connected", f"Stream {self.stream_id} ({cfg.delivery}), waiting for the verification event")
        if cfg.delivery == "poll" and (self._poll_task is None or self._poll_task.done()):
            self._poll_task = asyncio.create_task(self._poll_loop())

    async def _get_token(self, http: httpx.AsyncClient) -> str:
        assert self.config is not None and self.metadata is not None  # nosec B101 - connect() sets both
        try:
            token_endpoint = (await http.get(f"{self.config.transmitter.rstrip('/')}/.well-known/oauth-authorization-server")).json()["token_endpoint"]
        except (httpx.HTTPError, KeyError, ValueError):
            token_endpoint = f"{self.metadata['issuer']}/ssf/token"
        response = await http.post(token_endpoint, data={"grant_type": "client_credentials", "scope": "ssf.manage ssf.read"},
                                   auth=(self.config.client_id, self.config.client_secret))
        if response.status_code != 200:
            raise ReceiverError(f"PhoneHome refused the client credentials (HTTP {response.status_code})")
        self._token = response.json()["access_token"]
        return self._token

    async def _load_keys(self, http: httpx.AsyncClient) -> None:
        assert self.metadata is not None  # nosec B101
        jwks = (await http.get(self.metadata["jwks_uri"])).raise_for_status().json()
        self.keys = {k["kid"]: _rsa_key(k) for k in jwks.get("keys", []) if k.get("kty") == "RSA" and k.get("kid")}

    async def stop(self) -> None:
        if self._poll_task is not None:
            self._poll_task.cancel()

    # -- receiving ---------------------------------------------------------------

    async def receive(self, token: str) -> dict[str, Any] | None:
        """Validate one SET and act on it. Raises SetError with an RFC 8935 error code on failure."""
        payload = await self._validate(token)
        if payload is None:
            return None  # a duplicate: accepted again, acted on once
        self._act(payload)
        return payload

    async def _validate(self, token: str) -> dict[str, Any] | None:
        if self.metadata is None or self.audience is None:
            raise SetError("access_denied", "This receiver isn't connected to a transmitter yet")
        parts = token.strip().split(".")
        if len(parts) != 3:
            raise SetError("invalid_request", "Not a compact JWS")
        try:
            header = json.loads(_b64d(parts[0]))
            payload = json.loads(_b64d(parts[1]))
            signature = _b64d(parts[2])
        except (ValueError, TypeError):
            raise SetError("invalid_request", "The SET couldn't be decoded") from None
        if not isinstance(header, dict) or not isinstance(payload, dict):
            raise SetError("invalid_request", "The SET couldn't be decoded")
        if header.get("typ") != "secevent+jwt":
            raise SetError("invalid_request", "typ must be secevent+jwt")
        if header.get("alg") != "RS256":
            raise SetError("invalid_request", "Only RS256 is accepted")  # never 'none' or an HMAC with a public key
        key = self.keys.get(str(header.get("kid")))
        if key is None:
            async with self._client() as http:
                await self._load_keys(http)  # the transmitter may have rotated its key
            key = self.keys.get(str(header.get("kid")))
        if key is None:
            raise SetError("invalid_key", "Unknown signing key")
        try:
            key.verify(signature, f"{parts[0]}.{parts[1]}".encode("ascii"), padding.PKCS1v15(), hashes.SHA256())
        except InvalidSignature:
            raise SetError("invalid_key", "Bad signature") from None
        if payload.get("iss") != self.metadata["issuer"]:
            raise SetError("invalid_issuer", "Unexpected issuer")
        audience = payload.get("aud")
        if not (audience == self.audience or (isinstance(audience, list) and self.audience in audience)):
            raise SetError("invalid_audience", "This SET is for someone else")
        iat = payload.get("iat")
        now = time.time()
        if not isinstance(iat, (int, float)) or iat > now + MAX_CLOCK_SKEW or iat < now - MAX_SET_AGE:
            raise SetError("invalid_request", "iat is missing or out of range")
        events = payload.get("events")
        if not isinstance(events, dict) or len(events) != 1 or not isinstance(next(iter(events.values())), dict):
            raise SetError("invalid_request", "A SET must carry exactly one event")
        if not isinstance(payload.get("sub_id"), dict) or not isinstance(payload.get("jti"), str):
            raise SetError("invalid_request", "sub_id and jti are required")
        jti = payload["jti"]
        if jti in self.seen:
            return None
        self.seen[jti] = now
        while len(self.seen) > 5000:
            self.seen.popitem(last=False)
        return payload

    # -- what the bank does ------------------------------------------------------

    def _act(self, payload: dict[str, Any]) -> None:
        event_type, event = next(iter(payload["events"].items()))
        received = time.time()
        if event_type == VERIFICATION:
            if payload["sub_id"] == {"format": "opaque", "id": self.stream_id} and event.get("state") == self.verify_state:
                self.verified_at = received
                self._note("verified", "Stream verified: PhoneHome can reach the fraud desk", payload, received)
            else:
                self._note("verification", "Verification event received (not one we asked for)", payload, received)
            return
        if event_type == STREAM_UPDATED:
            self._note("stream", f"PhoneHome set this stream to {event.get('status')}", payload, received)
            return
        customer = self.bank.find_subject(payload["sub_id"])
        if customer is None:
            self._note("ignored", "Not one of our customers: ignored", payload, received)
            return
        reason = (event.get("reason_user") or {}).get("en") if isinstance(event.get("reason_user"), dict) else None
        if event_type == SESSION_REVOKED:
            count = self.bank.revoke_sessions(customer, reason or "Signed out after a security alert.")
            action = f"Signed {customer.name} out of {count} session{'s' if count != 1 else ''}"
        elif event_type == CREDENTIAL_CHANGE:
            if event.get("credential_type") in ("phone-sms", "phone-voice") and event.get("change_type") in ("revoke", "delete"):
                self.bank.set_sms_trusted(customer, False)
                action = "Paused text-message codes and password resets"
            else:
                action = f"Noted a {event.get('credential_type')} change"
        elif event_type == DEVICE_COMPLIANCE_CHANGE:
            if event.get("current_status") == "not-compliant":
                self.bank.freeze_card(customer, "Frozen automatically: phone reported stolen")
                action = "Froze the debit card"
            else:
                action = "Phone compliant again (the card stays frozen until the customer unfreezes it)"
        elif event_type == RISK_LEVEL_CHANGE:
            level = str(event.get("current_level", "")).upper()
            self.bank.set_risk(customer, level, reason)
            action = {
                "HIGH": "Risk HIGH: sign-in paused until the theft is resolved",
                "MEDIUM": "Risk MEDIUM: extra checks on new payees and resets",
                "LOW": "Risk LOW: sign-in and text-message resets allowed again",
            }.get(level, f"Risk level {level}")
        else:
            action = "Event type not handled"
        self._note("action", action, payload, received)

    def _note(self, kind: str, text: str, payload: dict[str, Any] | None = None, received: float | None = None) -> None:
        entry: dict[str, Any] = {"at": received or time.time(), "kind": kind, "text": text}
        if payload is not None:
            event_type, event = next(iter(payload["events"].items()))
            entry.update({
                "jti": payload.get("jti"), "txn": payload.get("txn"), "iat": payload.get("iat"),
                "event": event_type.rsplit("/", 1)[-1], "subject": payload.get("sub_id"),
                "initiating_entity": event.get("initiating_entity"),
                "reason_admin": (event.get("reason_admin") or {}).get("en") if isinstance(event.get("reason_admin"), dict) else None,
            })
        self.log.appendleft(entry)
        self.bank.changed()
        log.info("%s: %s", kind, text)

    # -- poll delivery (RFC 8936) ------------------------------------------------

    async def _poll_loop(self) -> None:
        backoff = 1.0
        while True:
            try:
                async with self._client() as http:
                    while True:
                        token = self._token or await self._get_token(http)
                        assert self._poll_url is not None  # nosec B101 - set by connect()
                        response = await http.post(self._poll_url, headers={"Authorization": f"Bearer {token}"},
                                                   json={"ack": self._acks, "maxEvents": 20, "returnImmediately": False})
                        if response.status_code == 401:
                            self._token = None
                            continue
                        response.raise_for_status()
                        self._acks = []
                        for jti, token_value in response.json().get("sets", {}).items():
                            try:
                                await self.receive(token_value)
                            except SetError as exc:
                                log.warning("rejected polled SET %s: %s", jti, exc.description)
                            self._acks.append(jti)  # acknowledged either way, so it isn't redelivered forever
                        backoff = 1.0
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # keep polling through outages
                log.warning("poll failed: %s", exc)
                await asyncio.sleep(backoff)
                backoff = min(backoff * 2, 30.0)

    # -- view ----------------------------------------------------------------------

    def view(self) -> dict[str, Any]:
        return {
            "status": self.status, "error": self.error,
            "transmitter": self.config.transmitter if self.config else None,
            "delivery": self.config.delivery if self.config else None,
            "stream_id": self.stream_id, "verified_at": self.verified_at,
            "log": list(self.log),
        }
