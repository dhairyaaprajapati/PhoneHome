from __future__ import annotations

import base64
import hashlib
import json
import secrets
import time
from typing import Any

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi.testclient import TestClient

from phonehome_server.config import load_settings
from phonehome_server.main import create_app

PASSWORD = "correct horse battery"


@pytest.fixture()
def app(tmp_path):
    settings = load_settings(
        data_dir=tmp_path, argon2_time_cost=1, argon2_memory_kib=8192, argon2_parallelism=1,
        monitor_interval=3600.0,
    )
    return create_app(settings)


@pytest.fixture()
def ctx(app):
    return app.state.ctx


@pytest.fixture()
def client(app):
    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture()
def owner(client, ctx):
    """A logged-in dashboard client with the CSRF header pre-set."""
    response = client.post("/api/setup", json={"token": ctx.setup_token, "username": "dhairya", "password": PASSWORD})
    assert response.status_code == 200, response.text
    client.headers["X-CSRF-Token"] = response.json()["csrf_token"]
    return client


class FakeDevice:
    """Independent client-side implementation of the signing protocol (mirrors the Android app)."""

    def __init__(self, client: TestClient) -> None:
        self.client = client
        self.key = ec.generate_private_key(ec.SECP256R1())
        spki = self.key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        self.public_b64 = base64.b64encode(spki).decode()
        self.device_id: str | None = None
        self.server_key: ec.EllipticCurvePublicKey | None = None

    def signed_headers(self, path: str, body: bytes, device_id: str, timestamp: int | None = None, nonce: str | None = None) -> dict[str, str]:
        timestamp = int(time.time()) if timestamp is None else timestamp
        nonce = nonce or secrets.token_hex(16)
        canonical = "\n".join(["PH1-REQ", "POST", path, device_id, str(timestamp), nonce, hashlib.sha256(body).hexdigest()])
        signature = self.key.sign(canonical.encode(), ec.ECDSA(hashes.SHA256()))
        return {
            "Content-Type": "application/json",
            "X-PH-Device": device_id,
            "X-PH-Timestamp": str(timestamp),
            "X-PH-Nonce": nonce,
            "X-PH-Signature": base64.b64encode(signature).decode(),
        }

    def verify_response(self, response, nonce: str, device_id: str | None = None) -> dict[str, Any]:
        assert self.server_key is not None
        canonical = "\n".join(["PH1-RES", device_id or self.device_id or "", nonce, hashlib.sha256(response.content).hexdigest()])
        self.server_key.verify(base64.b64decode(response.headers["X-PH-Signature"]), canonical.encode(), ec.ECDSA(hashes.SHA256()))
        return response.json()

    def pair(self, code: str, name: str = "Test Pixel") -> dict[str, Any]:
        body = json.dumps({"code": code, "public_key": self.public_b64, "name": name, "model": "Pixel 10 Pro",
                           "os_version": "Android 16", "app_version": "1.0.0", "key_level": "strongbox"}).encode()
        headers = self.signed_headers("/api/device/pair", body, "new")
        response = self.client.post("/api/device/pair", content=body, headers=headers)
        assert response.status_code == 200, response.text
        data = response.json()
        self.device_id = data["device_id"]
        self.server_key = serialization.load_der_public_key(base64.b64decode(data["server_public_key"]))  # type: ignore[assignment]
        self.verify_response(response, headers["X-PH-Nonce"])
        return data

    def call(self, path: str, payload: dict[str, Any], **header_overrides: Any):
        assert self.device_id
        body = json.dumps(payload).encode()
        headers = self.signed_headers(path, body, self.device_id, **header_overrides)
        response = self.client.post(path, content=body, headers=headers)
        return response, headers["X-PH-Nonce"]

    def upload(self, path: str, body: bytes, content_type: str = "image/jpeg"):
        assert self.device_id
        headers = self.signed_headers(path, body, self.device_id)
        headers["Content-Type"] = content_type
        return self.client.post(path, content=body, headers=headers), headers["X-PH-Nonce"]

    def checkin(self, **payload: Any) -> dict[str, Any]:
        response, nonce = self.call("/api/device/checkin", payload)
        assert response.status_code == 200, response.text
        return self.verify_response(response, nonce)

    def poll(self, wait: int = 0) -> dict[str, Any]:
        response, nonce = self.call("/api/device/poll", {"wait": wait})
        assert response.status_code == 200, response.text
        return self.verify_response(response, nonce)


@pytest.fixture()
def device(owner):
    code = owner.post("/api/pairing-codes").json()["code"]
    fake = FakeDevice(owner)
    fake.pair(code)
    return fake


def event(kind: str, **data: Any) -> dict[str, Any]:
    return {"id": secrets.token_hex(8), "type": kind, "ts": int(time.time()), "data": data}
