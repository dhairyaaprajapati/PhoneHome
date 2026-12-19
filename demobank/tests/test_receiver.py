"""Demo Bank as an SSF receiver, against a fake transmitter: validation, and what each signal does."""

from __future__ import annotations

import base64
import json
import time
import uuid
from typing import Any

import httpx
import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from fastapi.testclient import TestClient

from demobank.app import create_app
from demobank.receiver import (
    CREDENTIAL_CHANGE,
    DEVICE_COMPLIANCE_CHANGE,
    RISK_LEVEL_CHANGE,
    SESSION_REVOKED,
    VERIFICATION,
    ReceiverConfig,
)

ISSUER = "http://ph.test"
EMAIL = "dhairya@example.com"


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def uint(value: int) -> str:
    return b64(value.to_bytes((value.bit_length() + 7) // 8, "big"))


class FakeTransmitter:
    def __init__(self) -> None:
        self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.kid = "test-key"
        self.verify_requests: list[dict[str, Any]] = []
        self.stream_bodies: list[dict[str, Any]] = []

    def jwk(self) -> dict[str, str]:
        numbers = self.key.public_key().public_numbers()
        return {"kty": "RSA", "kid": self.kid, "n": uint(numbers.n), "e": uint(numbers.e), "alg": "RS256", "use": "sig"}

    def __call__(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/.well-known/ssf-configuration":
            return httpx.Response(200, json={
                "issuer": ISSUER, "jwks_uri": f"{ISSUER}/ssf/jwks.json", "spec_version": "1_0",
                "configuration_endpoint": f"{ISSUER}/ssf/stream", "status_endpoint": f"{ISSUER}/ssf/status",
                "verification_endpoint": f"{ISSUER}/ssf/verify", "delivery_methods_supported": ["urn:ietf:rfc:8935"]})
        if path == "/.well-known/oauth-authorization-server":
            return httpx.Response(200, json={"issuer": ISSUER, "token_endpoint": f"{ISSUER}/ssf/token"})
        if path == "/ssf/jwks.json":
            return httpx.Response(200, json={"keys": [self.jwk()]})
        if path == "/ssf/token":
            assert request.headers["authorization"].startswith("Basic ")
            return httpx.Response(200, json={"access_token": "tok", "token_type": "Bearer", "expires_in": 1800})
        if path == "/ssf/stream" and request.method == "GET":
            return httpx.Response(200, json=[])
        if path == "/ssf/stream" and request.method == "POST":
            body = json.loads(request.content)
            self.stream_bodies.append(body)
            return httpx.Response(201, json={"stream_id": "phs_1", "iss": ISSUER, "aud": "phc_demo",
                                             "delivery": {"method": body["delivery"]["method"], "endpoint_url": body["delivery"]["endpoint_url"]}})
        if path == "/ssf/verify":
            self.verify_requests.append(json.loads(request.content))
            return httpx.Response(204)
        return httpx.Response(404)

    def set(self, event_type: str, event: dict[str, Any], sub_id: dict[str, Any] | None = None, **overrides: Any) -> str:
        header = {"alg": "RS256", "typ": "secevent+jwt", "kid": self.kid, **overrides.pop("header", {})}
        payload = {"iss": ISSUER, "jti": uuid.uuid4().hex, "iat": int(time.time()), "aud": "phc_demo", "txn": "t1",
                   "sub_id": sub_id or {"format": "email", "email": EMAIL}, "events": {event_type: event}, **overrides}
        signing_input = b64(json.dumps(header).encode()) + "." + b64(json.dumps(payload).encode())
        signature = self.key.sign(signing_input.encode(), padding.PKCS1v15(), hashes.SHA256())
        return signing_input + "." + b64(signature)


@pytest.fixture()
def transmitter():
    return FakeTransmitter()


@pytest.fixture()
def bank(transmitter):
    config = ReceiverConfig(ISSUER, "phc_demo", "secret", "http://bank.test", "push")
    app = create_app(config, EMAIL, "demo-password", transport=httpx.MockTransport(transmitter), auto_connect=False)
    with TestClient(app) as client:
        assert client.post("/api/desk/connect").status_code == 200
        client.push_headers = {  # type: ignore[attr-defined]
            "Authorization": f"Bearer {app.state.receiver.push_secret}", "Content-Type": "application/secevent+jwt"}
        client.receiver = app.state.receiver  # type: ignore[attr-defined]
        yield client


def push(bank, token: str, headers: dict[str, str] | None = None) -> httpx.Response:
    return bank.post("/ssf/events", content=token, headers=headers or bank.push_headers)


def test_connect_creates_a_push_stream_and_asks_for_verification(bank, transmitter):
    body = transmitter.stream_bodies[0]
    assert body["delivery"] == {"method": "urn:ietf:rfc:8935", "endpoint_url": "http://bank.test/ssf/events",
                                "authorization_header": f"Bearer {bank.receiver.push_secret}"}
    assert set(body["events_requested"]) == {SESSION_REVOKED, CREDENTIAL_CHANGE, DEVICE_COMPLIANCE_CHANGE, RISK_LEVEL_CHANGE}
    state = transmitter.verify_requests[0]["state"]
    assert push(bank, transmitter.set(VERIFICATION, {"state": state}, {"format": "opaque", "id": "phs_1"})).status_code == 202
    assert bank.get("/api/desk").json()["receiver"]["verified_at"]


def test_theft_signals_end_the_session_and_lock_things_down(bank, transmitter):
    assert bank.post("/api/login", json={"email": EMAIL, "password": "demo-password"}).status_code == 200
    assert bank.get("/api/account").status_code == 200

    reason = "Your phone was reported stolen, so you were signed out to keep your account safe."
    assert push(bank, transmitter.set(SESSION_REVOKED, {"reason_user": {"en": reason}, "initiating_entity": "policy"})).status_code == 202
    gone = bank.get("/api/account")
    assert gone.status_code == 401 and gone.json()["detail"] == {"revoked": True, "reason": reason}

    push(bank, transmitter.set(CREDENTIAL_CHANGE, {"credential_type": "phone-sms", "change_type": "revoke"}))
    push(bank, transmitter.set(DEVICE_COMPLIANCE_CHANGE, {"previous_status": "compliant", "current_status": "not-compliant"}))
    push(bank, transmitter.set(RISK_LEVEL_CHANGE, {"principal": "USER", "current_level": "HIGH", "previous_level": "LOW"}))

    desk = bank.get("/api/desk").json()
    assert desk["risk"] == "HIGH" and desk["card_frozen"] and not desk["sms_resets"] and desk["sessions"] == []
    blocked = bank.post("/api/login", json={"email": EMAIL, "password": "demo-password"})
    assert blocked.status_code == 403 and "reported stolen" in blocked.json()["detail"]
    reset = bank.post("/api/reset-password", json={"email": EMAIL}).json()
    assert reset["ok"] is False and "paused" in reset["message"]
    actions = [entry["text"] for entry in desk["receiver"]["log"] if entry["kind"] == "action"]
    assert actions == ["Risk HIGH: sign-in paused until the theft is resolved", "Froze the debit card",
                       "Paused text-message codes and password resets", "Signed Dhairya Prajapati out of 1 session"]


def test_recovery_reopens_sign_in_but_leaves_the_card_to_the_customer(bank, transmitter):
    push(bank, transmitter.set(DEVICE_COMPLIANCE_CHANGE, {"current_status": "not-compliant"}))
    push(bank, transmitter.set(RISK_LEVEL_CHANGE, {"current_level": "HIGH"}))
    push(bank, transmitter.set(RISK_LEVEL_CHANGE, {"current_level": "LOW", "previous_level": "HIGH"}))
    push(bank, transmitter.set(DEVICE_COMPLIANCE_CHANGE, {"current_status": "compliant"}))
    assert bank.post("/api/login", json={"email": EMAIL, "password": "demo-password"}).status_code == 200
    account = bank.get("/api/account").json()
    assert account["card"]["frozen"] is True and account["sms_resets"] is True
    assert bank.post("/api/card/unfreeze").json()["card"]["frozen"] is False


def test_medium_risk_asks_for_an_extra_check_on_payments(bank, transmitter):
    bank.post("/api/login", json={"email": EMAIL, "password": "demo-password"})
    push(bank, transmitter.set(RISK_LEVEL_CHANGE, {"current_level": "MEDIUM", "previous_level": "LOW"}))
    response = bank.post("/api/transfer", json={"to": "Someone new", "pounds": 500})
    assert response.status_code == 403 and "Extra check" in response.json()["detail"]


@pytest.mark.parametrize("mutate, error", [
    (lambda t, tok: tok[:-6] + ("AAAAAA" if not tok.endswith("AAAAAA") else "BBBBBB"), "invalid_key"),
    (lambda t, tok: t.set(SESSION_REVOKED, {}, header={"alg": "none"}), "invalid_request"),
    (lambda t, tok: t.set(SESSION_REVOKED, {}, header={"typ": "JWT"}), "invalid_request"),
    (lambda t, tok: t.set(SESSION_REVOKED, {}, aud="someone-else"), "invalid_audience"),
    (lambda t, tok: t.set(SESSION_REVOKED, {}, iss="http://evil.test"), "invalid_issuer"),
    (lambda t, tok: t.set(SESSION_REVOKED, {}, header={"kid": "unknown"}), "invalid_key"),
    (lambda t, tok: t.set(SESSION_REVOKED, {}, iat=int(time.time()) - 3 * 86400), "invalid_request"),
    (lambda t, tok: t.set(SESSION_REVOKED, {}, events={SESSION_REVOKED: {}, RISK_LEVEL_CHANGE: {}}), "invalid_request"),
    (lambda t, tok: "not.a.jwt", "invalid_request"),
])
def test_bad_sets_are_refused_with_rfc8935_errors(bank, transmitter, mutate, error):
    bank.post("/api/login", json={"email": EMAIL, "password": "demo-password"})
    token = mutate(transmitter, transmitter.set(SESSION_REVOKED, {}))
    response = push(bank, token)
    assert response.status_code == 400 and response.json()["err"] == error
    assert bank.get("/api/account").status_code == 200  # nothing happened to the account


def test_push_endpoint_requires_the_agreed_credentials(bank, transmitter):
    token = transmitter.set(SESSION_REVOKED, {})
    wrong = push(bank, token, {"Authorization": "Bearer guess", "Content-Type": "application/secevent+jwt"})
    assert wrong.status_code == 401 and wrong.json()["err"] == "authentication_failed"
    plain = push(bank, token, {**bank.push_headers, "Content-Type": "application/json"})
    assert plain.status_code == 400


def test_a_redelivered_set_is_accepted_but_acted_on_once(bank, transmitter):
    bank.post("/api/login", json={"email": EMAIL, "password": "demo-password"})
    token = transmitter.set(SESSION_REVOKED, {})
    assert push(bank, token).status_code == 202
    bank.post("/api/login", json={"email": EMAIL, "password": "demo-password"})
    assert push(bank, token).status_code == 202  # e.g. the transmitter retried after a timeout
    assert bank.get("/api/account").status_code == 200  # the second session survives the replay


def test_signals_about_strangers_are_ignored(bank, transmitter):
    bank.post("/api/login", json={"email": EMAIL, "password": "demo-password"})
    assert push(bank, transmitter.set(SESSION_REVOKED, {}, {"format": "email", "email": "someone@else.test"})).status_code == 202
    assert bank.get("/api/account").status_code == 200
