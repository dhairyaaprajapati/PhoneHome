from __future__ import annotations

import json
import threading
import time

from .conftest import FakeDevice


def test_pairing_returns_pinned_server_key(owner, ctx):
    code = owner.post("/api/pairing-codes").json()["code"]
    fake = FakeDevice(owner)
    data = fake.pair(code)
    assert data["server_fingerprint"] == ctx.server_key.fingerprint
    assert data["config"]["mode"] == "normal"
    devices = owner.get("/api/devices").json()["devices"]
    assert [d["name"] for d in devices] == ["Test Pixel"]
    # The code is single-use.
    again = FakeDevice(owner)
    body = json.dumps({"code": code, "public_key": again.public_b64, "name": "Other"}).encode()
    response = owner.post("/api/device/pair", content=body, headers=again.signed_headers("/api/device/pair", body, "new"))
    assert response.status_code == 403


def test_pairing_needs_proof_of_possession(owner):
    code = owner.post("/api/pairing-codes").json()["code"]
    victim, attacker = FakeDevice(owner), FakeDevice(owner)
    body = json.dumps({"code": code, "public_key": victim.public_b64, "name": "Spoof"}).encode()
    # Signed with a different key than the one being enrolled.
    response = owner.post("/api/device/pair", content=body, headers=attacker.signed_headers("/api/device/pair", body, "new"))
    assert response.status_code == 401


def test_pairing_brute_force_burns_codes(owner, ctx):
    code = owner.post("/api/pairing-codes").json()["code"]
    for attempt in range(10):
        fake = FakeDevice(owner)
        wrong = f"{(int(code) + attempt + 1) % 1_000_000:06d}"
        body = json.dumps({"code": wrong, "public_key": fake.public_b64, "name": "x"}).encode()
        owner.post("/api/device/pair", content=body, headers=fake.signed_headers("/api/device/pair", body, "new"))
    fake = FakeDevice(owner)
    body = json.dumps({"code": code, "public_key": fake.public_b64, "name": "x"}).encode()
    response = owner.post("/api/device/pair", content=body, headers=fake.signed_headers("/api/device/pair", body, "new"))
    assert response.status_code in (403, 429)  # the real code no longer works


def test_signed_checkin_and_response_signature(device, owner):
    reply = device.checkin(
        status={"battery": {"level": 81, "charging": False}, "sim": {"state": "ready", "operator": "23410"}},
        location={"lat": 51.5308, "lon": -0.1238, "accuracy": 12.0, "provider": "gps", "time": int(time.time() * 1000)},
    )
    assert reply["config"]["heartbeat_seconds"] == 900
    detail = owner.get(f"/api/devices/{device.device_id}").json()
    assert detail["device"]["battery"]["level"] == 81
    assert detail["device"]["location"]["lat"] == 51.5308
    assert len(detail["path"]) == 1


def test_tampered_body_is_rejected(device, owner):
    body = json.dumps({"status": {"battery": {"level": 50}}}).encode()
    headers = device.signed_headers("/api/device/checkin", body, device.device_id)
    tampered = body.replace(b"50", b"99")
    assert owner.post("/api/device/checkin", content=tampered, headers=headers).status_code == 401


def test_replayed_request_is_rejected(device, owner):
    body = b'{"wait": 0}'
    headers = device.signed_headers("/api/device/poll", body, device.device_id)
    assert owner.post("/api/device/poll", content=body, headers=headers).status_code == 200
    assert owner.post("/api/device/poll", content=body, headers=headers).status_code == 401


def test_stale_timestamp_is_rejected(device):
    response, _ = device.call("/api/device/poll", {"wait": 0}, timestamp=int(time.time()) - 3600)
    assert response.status_code == 401
    assert "clock" in response.json()["detail"].lower()


def test_oversized_body_is_rejected(device):
    response, _ = device.call("/api/device/checkin", {"status": {"junk": "x" * 70_000}})
    assert response.status_code == 413


def test_removed_device_is_locked_out(device, owner):
    assert owner.delete(f"/api/devices/{device.device_id}").status_code == 200
    response, _ = device.call("/api/device/poll", {"wait": 0})
    assert response.status_code == 401


def test_command_round_trip(device, owner):
    sent = owner.post(f"/api/devices/{device.device_id}/commands", json={"type": "ring", "params": {"seconds": 20}}).json()
    assert sent["status"] == "pending"
    commands = device.poll()["commands"]
    assert commands == [{"id": sent["id"], "type": "ring", "params": {"seconds": 20}}]
    assert device.poll()["commands"] == []  # not handed out twice straight away
    device.checkin(results=[{"id": sent["id"], "status": "done", "detail": "Rang for 20 s"}])
    history = owner.get(f"/api/devices/{device.device_id}").json()["commands"]
    assert history[0]["status"] == "done" and history[0]["detail"] == "Rang for 20 s"


def test_invalid_command_params(device, owner):
    response = owner.post(f"/api/devices/{device.device_id}/commands", json={"type": "ring", "params": {"seconds": 9999}})
    assert response.status_code == 422
    response = owner.post(f"/api/devices/{device.device_id}/commands", json={"type": "wipe"})
    assert response.status_code == 422  # there is deliberately no remote wipe


def test_long_poll_wakes_up_when_a_command_arrives(device, owner):
    result: dict = {}

    def wait_for_command() -> None:
        start = time.monotonic()
        result["reply"] = device.poll(wait=10)
        result["elapsed"] = time.monotonic() - start

    waiter = threading.Thread(target=wait_for_command)
    waiter.start()
    time.sleep(0.5)
    owner.post(f"/api/devices/{device.device_id}/commands", json={"type": "locate"})
    waiter.join(timeout=10)
    assert result["reply"]["commands"][0]["type"] == "locate"
    assert result["elapsed"] < 5


def test_lost_mode_changes_device_config(device, owner):
    response = owner.post(f"/api/devices/{device.device_id}/lost-mode",
                          json={"enabled": True, "message": "Reward if found", "contact": "+44 7700 900123", "siren": True})
    assert response.json()["mode"] == "lost"
    config = device.poll()["config"]
    assert config["mode"] == "lost" and config["heartbeat_seconds"] == 30
    assert config["lost"] == {"message": "Reward if found", "contact": "+44 7700 900123", "siren": True}
    owner.post(f"/api/devices/{device.device_id}/lost-mode", json={"enabled": False})
    assert device.poll()["config"]["mode"] == "normal"
