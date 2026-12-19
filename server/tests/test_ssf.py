"""Theft Signal Network, transmitter side: SSF 1.0 metadata, OAuth, streams, signed SETs, push and poll."""

from __future__ import annotations

import base64
import json
import time
from typing import Any

import httpx
import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicNumbers

from phonehome_server import ssf

from .conftest import event

RECEIVER = "http://127.0.0.1:8100/ssf/events"
CAEP = "https://schemas.openid.net/secevent/caep/event-type/"


# ---------------------------------------------------------------------------
# Helpers: an independent receiver-side implementation of the checks
# ---------------------------------------------------------------------------


def b64d(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def decode_set(client, token: str) -> tuple[dict[str, Any], dict[str, Any]]:
    """Verify a SET exactly as a receiver would: the key from jwks_uri, RS256, typ secevent+jwt."""
    header_b64, payload_b64, signature_b64 = token.split(".")
    header = json.loads(b64d(header_b64))
    assert header["typ"] == "secevent+jwt" and header["alg"] == "RS256"
    jwk = next(k for k in client.get("/ssf/jwks.json").json()["keys"] if k["kid"] == header["kid"])
    key = RSAPublicNumbers(int.from_bytes(b64d(jwk["e"]), "big"), int.from_bytes(b64d(jwk["n"]), "big")).public_key()
    key.verify(b64d(signature_b64), f"{header_b64}.{payload_b64}".encode(), padding.PKCS1v15(), hashes.SHA256())
    payload = json.loads(b64d(payload_b64))
    assert "sub" not in payload and "exp" not in payload  # SSF 1.0 section 4
    return header, payload


def wait_until(predicate, timeout: float = 5.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.02)
    raise AssertionError("timed out waiting for delivery")


class FakeReceiver:
    """Stands in for a bank's push endpoint (RFC 8935)."""

    def __init__(self, status: int = 202, body: dict[str, Any] | None = None) -> None:
        self.status = status
        self.body = body
        self.requests: list[httpx.Request] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        return httpx.Response(self.status, json=self.body) if self.body else httpx.Response(self.status)

    def sets(self, client) -> list[dict[str, Any]]:
        return [decode_set(client, r.content.decode())[1] for r in self.requests]


def link(owner, name: str = "Demo Bank", email: str = "dhairya@example.com") -> dict[str, Any]:
    response = owner.post("/api/signals/services", json={"name": name, "subject_email": email})
    assert response.status_code == 200, response.text
    return response.json()


def get_token(client, service: dict[str, Any], scope: str | None = None) -> str:
    form = {"grant_type": "client_credentials"}
    if scope:
        form["scope"] = scope
    response = client.post("/ssf/token", data=form, auth=(service["client_id"], service["client_secret"]))
    assert response.status_code == 200, response.text
    assert response.headers["cache-control"] == "no-store"
    return response.json()["access_token"]


def bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture()
def receiver(ctx):
    fake = FakeReceiver()
    ctx.http_transport = httpx.MockTransport(fake)
    return fake


@pytest.fixture()
def push_stream(owner, receiver):
    service = link(owner)
    token = get_token(owner, service)
    response = owner.post("/ssf/stream", headers=bearer(token), json={
        "delivery": {"method": ssf.PUSH, "endpoint_url": RECEIVER, "authorization_header": "Bearer receiver-secret"},
        "description": "Demo Bank fraud team",
    })
    assert response.status_code == 201, response.text
    return {**service, "token": token, "stream": response.json()}


def delivered(ctx, count: int) -> bool:
    row = ctx.db.one("SELECT COUNT(*) AS n FROM signal_deliveries WHERE status IN ('delivered', 'acked', 'failed')")
    return row["n"] >= count


# ---------------------------------------------------------------------------
# Discovery and keys
# ---------------------------------------------------------------------------


def test_transmitter_metadata(client):
    meta = client.get("/.well-known/ssf-configuration").json()
    assert meta["issuer"] == "http://testserver" and meta["spec_version"] == "1_0"
    for key in ("jwks_uri", "configuration_endpoint", "status_endpoint", "verification_endpoint"):
        assert meta[key].startswith("http://testserver/ssf/")
    assert set(meta["delivery_methods_supported"]) == {ssf.PUSH, ssf.POLL}
    assert {"spec_urn": "urn:ietf:rfc:6749"} in meta["authorization_schemes"]
    oauth = client.get("/.well-known/oauth-authorization-server").json()
    assert oauth["token_endpoint"] == "http://testserver/ssf/token"
    assert oauth["grant_types_supported"] == ["client_credentials"]


def test_jwks_publishes_an_rs256_key_of_2048_bits(client, ctx):
    jwk = client.get("/ssf/jwks.json").json()["keys"][0]
    assert jwk["kty"] == "RSA" and jwk["alg"] == "RS256" and jwk["use"] == "sig" and jwk["kid"] == ctx.set_signer.kid
    assert len(b64d(jwk["n"])) * 8 >= 2048
    assert "d" not in jwk  # the private exponent never leaves the server


# ---------------------------------------------------------------------------
# OAuth client-credentials
# ---------------------------------------------------------------------------


def test_token_endpoint(owner):
    service = link(owner)
    token = get_token(owner, service, scope="ssf.read")
    assert token
    # client_secret_post works too
    response = owner.post("/ssf/token", data={"grant_type": "client_credentials", "client_id": service["client_id"],
                                              "client_secret": service["client_secret"]})
    assert response.status_code == 200 and response.json()["scope"] == "ssf.manage ssf.read"
    wrong = owner.post("/ssf/token", data={"grant_type": "client_credentials"}, auth=(service["client_id"], "nope"))
    assert wrong.status_code == 401 and wrong.json()["error"] == "invalid_client"
    grant = owner.post("/ssf/token", data={"grant_type": "password"}, auth=(service["client_id"], service["client_secret"]))
    assert grant.status_code == 400 and grant.json()["error"] == "unsupported_grant_type"
    scope = owner.post("/ssf/token", data={"grant_type": "client_credentials", "scope": "admin"},
                       auth=(service["client_id"], service["client_secret"]))
    assert scope.status_code == 400 and scope.json()["error"] == "invalid_scope"
    assert owner.post("/ssf/token", json={"grant_type": "client_credentials"}).status_code == 400


def test_token_guessing_is_rate_limited(owner):
    service = link(owner)
    for _ in range(20):
        owner.post("/ssf/token", data={"grant_type": "client_credentials"}, auth=(service["client_id"], "guess"))
    blocked = owner.post("/ssf/token", data={"grant_type": "client_credentials"}, auth=(service["client_id"], service["client_secret"]))
    assert blocked.status_code == 429 and "Retry-After" in blocked.headers


def test_stream_api_needs_a_token_with_the_right_scope(owner):
    service = link(owner)
    missing = owner.post("/ssf/stream", json={})
    assert missing.status_code == 401 and missing.headers["www-authenticate"].startswith("Bearer")
    assert owner.post("/ssf/stream", json={}, headers=bearer("made-up")).status_code == 401
    read_only = get_token(owner, service, scope="ssf.read")
    denied = owner.post("/ssf/stream", json={}, headers=bearer(read_only))
    assert denied.status_code == 403 and 'error="insufficient_scope"' in denied.headers["www-authenticate"]


# ---------------------------------------------------------------------------
# Stream management
# ---------------------------------------------------------------------------


def test_stream_lifecycle(owner, push_stream):
    token, config = push_stream["token"], push_stream["stream"]
    stream_id = config["stream_id"]
    assert config["iss"] == "http://testserver" and config["aud"] == push_stream["client_id"]
    assert config["delivery"] == {"method": ssf.PUSH, "endpoint_url": RECEIVER}  # the auth header is never echoed
    assert config["events_delivered"] == ssf.EVENTS_SUPPORTED

    assert owner.post("/ssf/stream", headers=bearer(token), json={}).status_code == 409
    assert owner.get("/ssf/stream", headers=bearer(token)).json()[0]["stream_id"] == stream_id
    patched = owner.patch("/ssf/stream", headers=bearer(token), json={"stream_id": stream_id, "events_requested": [ssf.SESSION_REVOKED]})
    assert patched.status_code == 200 and patched.json()["events_delivered"] == [ssf.SESSION_REVOKED]
    assert patched.json()["delivery"]["endpoint_url"] == RECEIVER  # PATCH keeps what wasn't sent

    assert owner.get(f"/ssf/status?stream_id={stream_id}", headers=bearer(token)).json()["status"] == "enabled"
    paused = owner.post("/ssf/status", headers=bearer(token), json={"stream_id": stream_id, "status": "paused", "reason": "maintenance"})
    assert paused.json() == {"stream_id": stream_id, "status": "paused", "reason": "maintenance"}
    assert owner.post("/ssf/status", headers=bearer(token), json={"stream_id": stream_id, "status": "sleepy"}).status_code == 400

    assert owner.delete(f"/ssf/stream?stream_id={stream_id}", headers=bearer(token)).status_code == 204
    assert owner.get(f"/ssf/stream?stream_id={stream_id}", headers=bearer(token)).status_code == 404
    assert owner.get("/ssf/stream", headers=bearer(token)).json() == []


def test_services_cant_see_each_others_streams(owner, push_stream):
    other = link(owner, "Other Bank")
    other_token = get_token(owner, other)
    stream_id = push_stream["stream"]["stream_id"]
    assert owner.get(f"/ssf/stream?stream_id={stream_id}", headers=bearer(other_token)).status_code == 404
    assert owner.delete(f"/ssf/stream?stream_id={stream_id}", headers=bearer(other_token)).status_code == 404


def test_push_endpoint_must_be_https_unless_local(owner):
    token = get_token(owner, link(owner))
    for url in ("http://bank.example/events", "ftp://bank.example/x", "https://user:pw@bank.example/x", ""):
        response = owner.post("/ssf/stream", headers=bearer(token), json={"delivery": {"method": ssf.PUSH, "endpoint_url": url}})
        assert response.status_code == 400, url
    assert owner.post("/ssf/stream", headers=bearer(token),
                      json={"delivery": {"method": ssf.PUSH, "endpoint_url": "https://bank.example/ssf"}}).status_code == 201


def test_verification_is_pushed_signed_and_rate_limited(owner, ctx, push_stream, receiver):
    token, stream_id = push_stream["token"], push_stream["stream"]["stream_id"]
    assert owner.post("/ssf/verify", headers=bearer(token), json={"stream_id": stream_id, "state": "abc123"}).status_code == 204
    wait_until(lambda: len(receiver.requests) == 1)
    request = receiver.requests[0]
    assert request.headers["content-type"] == "application/secevent+jwt"
    assert request.headers["authorization"] == "Bearer receiver-secret"
    _, payload = decode_set(owner, request.content.decode())
    assert payload["iss"] == "http://testserver" and payload["aud"] == push_stream["client_id"]
    assert payload["sub_id"] == {"format": "opaque", "id": stream_id}
    assert payload["events"] == {ssf.VERIFICATION: {"state": "abc123"}}
    again = owner.post("/ssf/verify", headers=bearer(token), json={"stream_id": stream_id})
    assert again.status_code == 429 and int(again.headers["retry-after"]) > 0
    service = owner.get("/api/signals").json()["services"][0]
    assert service["stream"]["verified_at"]


# ---------------------------------------------------------------------------
# Poll delivery
# ---------------------------------------------------------------------------


def test_poll_delivery_with_acks(owner, ctx):
    service = link(owner)
    token = get_token(owner, service)
    config = owner.post("/ssf/stream", headers=bearer(token), json={"events_requested": ssf.EVENTS_SUPPORTED}).json()
    stream_id = config["stream_id"]
    assert config["delivery"] == {"method": ssf.POLL, "endpoint_url": f"http://testserver/ssf/poll/{stream_id}"}
    owner.post("/ssf/verify", headers=bearer(token), json={"stream_id": stream_id, "state": "s1"})

    reply = owner.post(f"/ssf/poll/{stream_id}", headers=bearer(token), json={"returnImmediately": True}).json()
    assert len(reply["sets"]) == 1 and reply["moreAvailable"] is False
    jti, token_value = next(iter(reply["sets"].items()))
    _, payload = decode_set(owner, token_value)
    assert payload["jti"] == jti and payload["events"][ssf.VERIFICATION] == {"state": "s1"}

    acked = owner.post(f"/ssf/poll/{stream_id}", headers=bearer(token), json={"ack": [jti], "returnImmediately": True}).json()
    assert acked["sets"] == {}
    row = ctx.db.one("SELECT status, done_at FROM signal_deliveries WHERE jti = ?", (jti,))
    assert row["status"] == "acked" and row["done_at"]
    assert owner.post(f"/ssf/poll/{stream_id}", headers=bearer(token), json={"maxEvents": -1}).status_code == 400


def test_long_poll_returns_when_nothing_arrives(owner, monkeypatch):
    monkeypatch.setattr(ssf, "POLL_MAX_WAIT", 0.3)
    service = link(owner)
    token = get_token(owner, service)
    stream_id = owner.post("/ssf/stream", headers=bearer(token), json={}).json()["stream_id"]
    started = time.monotonic()
    reply = owner.post(f"/ssf/poll/{stream_id}", headers=bearer(token), json={"returnImmediately": False}).json()
    assert reply == {"sets": {}, "moreAvailable": False}
    assert time.monotonic() - started >= 0.25


# ---------------------------------------------------------------------------
# Theft signals
# ---------------------------------------------------------------------------


def test_failed_bank_guard_check_broadcasts_the_theft_signal(owner, ctx, device, push_stream, receiver):
    device.checkin(events=[event("guard_failed", app="Barclays", photo=False)])
    wait_until(lambda: delivered(ctx, 4))
    sets = receiver.sets(owner)
    types = [next(iter(s["events"])) for s in sets]
    assert types == [CAEP + "session-revoked", CAEP + "credential-change", CAEP + "device-compliance-change", CAEP + "risk-level-change"]
    assert all(s["sub_id"] == {"format": "email", "email": "dhairya@example.com"} for s in sets)
    assert len({s["txn"] for s in sets}) == 1  # one theft, one transaction id
    assert len({s["jti"] for s in sets}) == 4
    events = {next(iter(s["events"])): next(iter(s["events"].values())) for s in sets}
    revoked = events[CAEP + "session-revoked"]
    assert revoked["initiating_entity"] == "policy" and "Bank Guard" in revoked["reason_admin"]["en"]
    assert events[CAEP + "credential-change"]["credential_type"] == "phone-sms"
    assert events[CAEP + "credential-change"]["change_type"] == "revoke"
    assert events[CAEP + "device-compliance-change"]["current_status"] == "not-compliant"
    assert events[CAEP + "risk-level-change"] == {**events[CAEP + "risk-level-change"], "principal": "USER",
                                                  "current_level": "HIGH", "previous_level": "LOW"}

    overview = owner.get("/api/signals").json()
    incident = overview["incidents"][0]
    assert incident["level"] == "high" and incident["trigger"] == "bank_guard_failed"
    assert incident["seconds_to_contain"] is not None and incident["seconds_to_contain"] < 5
    assert {d["status"] for d in incident["deliveries"]} == {"delivered"}
    assert overview["open"][device.device_id]["level"] == "high"
    titles = [a["title"] for a in owner.get("/api/alerts").json()["alerts"]]
    assert any(t.startswith("Theft signals delivered to 1 service in") for t in titles)


def test_graduated_response_and_restoring_trust(owner, ctx, device, push_stream, receiver):
    # Owner switches on Lost Mode: missing, not stolen yet.
    owner.post(f"/api/devices/{device.device_id}/lost-mode", json={"enabled": True})
    wait_until(lambda: delivered(ctx, 1))
    first = receiver.sets(owner)[0]["events"]
    assert first[CAEP + "risk-level-change"]["current_level"] == "MEDIUM"
    assert first[CAEP + "risk-level-change"]["initiating_entity"] == "user"

    # Someone who knows the PIN unlocks it: now it's stolen.
    device.checkin(events=[event("unlock_success")])
    wait_until(lambda: delivered(ctx, 5))
    risk = receiver.sets(owner)[-1]["events"][CAEP + "risk-level-change"]
    assert risk["current_level"] == "HIGH" and risk["previous_level"] == "MEDIUM"

    # More evidence doesn't repeat the broadcast.
    device.checkin(events=[event("shield_block", app="Monzo")])
    time.sleep(0.2)
    assert len(receiver.requests) == 5

    # The owner gets the phone back.
    assert owner.post(f"/api/devices/{device.device_id}/restore-trust").status_code == 200
    wait_until(lambda: delivered(ctx, 7))
    tail = [s["events"] for s in receiver.sets(owner)[-2:]]
    assert tail[0][CAEP + "risk-level-change"]["current_level"] == "LOW"
    assert tail[1][CAEP + "device-compliance-change"]["current_status"] == "compliant"
    assert owner.get("/api/signals").json()["open"] == {}
    assert owner.post(f"/api/devices/{device.device_id}/restore-trust").status_code == 409


def test_report_stolen_from_the_dashboard(owner, ctx, device, push_stream, receiver):
    response = owner.post(f"/api/devices/{device.device_id}/report-stolen")
    assert response.status_code == 200 and response.json()["device"]["mode"] == "lost"
    wait_until(lambda: delivered(ctx, 4))
    revoked = receiver.sets(owner)[0]["events"][CAEP + "session-revoked"]
    assert revoked["initiating_entity"] == "user"


def test_new_fingerprint_raises_a_warning_level(owner, ctx, device, push_stream, receiver):
    device.checkin(events=[event("biometrics_changed", source="background")])
    wait_until(lambda: delivered(ctx, 1))
    assert receiver.sets(owner)[0]["events"][CAEP + "risk-level-change"]["current_level"] == "MEDIUM"


def test_owner_can_require_confirmation_before_stolen(owner, ctx, device, push_stream, receiver):
    settings = owner.get("/api/settings").json()
    settings.pop("ntfy_token_set")
    owner.put("/api/settings", json={**settings, "signals_auto_high": 0})
    device.checkin(events=[event("guard_failed", app="Barclays")])
    wait_until(lambda: delivered(ctx, 1))
    time.sleep(0.1)
    assert [next(iter(s["events"])) for s in receiver.sets(owner)] == [CAEP + "risk-level-change"]


def test_signals_can_be_switched_off(owner, ctx, device, push_stream, receiver):
    settings = owner.get("/api/settings").json()
    settings.pop("ntfy_token_set")
    owner.put("/api/settings", json={**settings, "signals_enabled": 0})
    device.checkin(events=[event("guard_failed", app="Barclays")])
    time.sleep(0.2)
    assert receiver.requests == []
    assert ctx.db.one("SELECT 1 FROM incidents") is None


def test_rejected_set_fails_without_retrying(owner, ctx, device, push_stream, receiver):
    receiver.status, receiver.body = 400, {"err": "invalid_audience", "description": "wrong aud"}
    device.checkin(events=[event("guard_failed", app="Barclays")])
    wait_until(lambda: delivered(ctx, 4))
    rows = ctx.db.all("SELECT status, attempts, detail FROM signal_deliveries")
    assert {r["status"] for r in rows} == {"failed"} and {r["attempts"] for r in rows} == {1}
    assert "invalid_audience" in rows[0]["detail"]
    titles = [a["title"] for a in owner.get("/api/alerts").json()["alerts"]]
    assert "Theft signals: 0 of 1 services reached" in titles


def test_unreachable_receiver_is_retried_in_order(owner, ctx, device, push_stream, receiver):
    receiver.status = 503
    device.checkin(events=[event("guard_failed", app="Barclays")])
    wait_until(lambda: len(receiver.requests) >= 1)
    time.sleep(0.2)
    assert len(receiver.requests) == 1  # the first SET failed, so the other three wait behind it
    rows = ctx.db.all("SELECT status, attempts, next_attempt FROM signal_deliveries ORDER BY id")
    assert rows[0]["status"] == "pending" and rows[0]["attempts"] == 1
    assert all(r["next_attempt"] >= rows[0]["next_attempt"] for r in rows[1:])

    receiver.status = 202
    ctx.db.run("UPDATE signal_deliveries SET next_attempt = 0")
    owner.portal.call(ssf.deliver_due, ctx)
    wait_until(lambda: delivered(ctx, 4))
    assert [next(iter(s["events"])) for s in receiver.sets(owner)[1:]][0] == CAEP + "session-revoked"


def test_paused_stream_holds_signals_until_resumed(owner, ctx, device, push_stream, receiver):
    token, stream_id = push_stream["token"], push_stream["stream"]["stream_id"]
    owner.post("/ssf/status", headers=bearer(token), json={"stream_id": stream_id, "status": "paused"})
    device.checkin(events=[event("guard_failed", app="Barclays")])
    time.sleep(0.2)
    assert receiver.requests == []
    owner.post("/ssf/status", headers=bearer(token), json={"stream_id": stream_id, "status": "enabled"})
    wait_until(lambda: delivered(ctx, 4))
    assert len(receiver.requests) == 4


def test_owner_can_disable_a_service_and_it_is_told(owner, ctx, push_stream, receiver):
    response = owner.post(f"/api/signals/services/{push_stream['client_id']}/status", json={"status": "disabled"})
    assert response.status_code == 200 and response.json()["stream"]["status"] == "disabled"
    wait_until(lambda: len(receiver.requests) == 1)
    _, payload = decode_set(owner, receiver.requests[0].content.decode())
    assert payload["events"] == {ssf.STREAM_UPDATED: {"status": "disabled", "reason": "Changed by the owner"}}


def test_unlinking_a_service_revokes_its_tokens(owner, push_stream):
    owner.delete(f"/api/signals/services/{push_stream['client_id']}")
    assert owner.get("/ssf/stream", headers=bearer(push_stream["token"])).status_code == 401
    assert owner.get("/api/signals").json()["services"] == []


def test_pairwise_subject_when_no_email_is_given(owner, ctx, device, receiver):
    service = link(owner, "Privacy-first Bank", email="")
    token = get_token(owner, service)
    owner.post("/ssf/stream", headers=bearer(token), json={"delivery": {"method": ssf.PUSH, "endpoint_url": RECEIVER}})
    device.checkin(events=[event("guard_failed", app="Barclays")])
    wait_until(lambda: delivered(ctx, 4))
    sub = receiver.sets(owner)[0]["sub_id"]
    assert sub["format"] == "iss_sub" and sub["iss"] == "http://testserver" and len(sub["sub"]) == 32


def test_test_signal_button(owner, ctx, push_stream, receiver):
    assert owner.post("/api/signals/test", json={}).json() == {"sent": 1}
    wait_until(lambda: len(receiver.requests) == 1)
    _, payload = decode_set(owner, receiver.requests[0].content.decode())
    assert payload["events"][ssf.VERIFICATION]["state"].startswith("phonehome-test-")


def test_signals_dashboard_api_is_owner_only(owner):
    owner.cookies.clear()
    assert owner.get("/api/signals").status_code == 401
    assert owner.post("/api/signals/services", json={"name": "x"}).status_code == 401
