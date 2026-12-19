"""Bank Guard: failed owner checks, automatic Lost Mode and intruder photos."""

from __future__ import annotations

import time

from phonehome_server import services

from .conftest import event

JPEG = b"\xff\xd8\xff\xe0" + b"\x00\x10JFIF" + bytes(200) + b"\xff\xd9"


def alerts(owner) -> list[dict]:
    return owner.get("/api/alerts").json()["alerts"]


def test_failed_owner_check_alerts_and_switches_on_lost_mode(device, owner):
    reply = device.checkin(events=[event("guard_failed", app="Barclays", package="com.barclays.android.barclaysmobilebanking", photo=True)])
    assert reply["config"]["mode"] == "lost"  # on by default: a failed check is a strong signal
    titles = [a["title"] for a in alerts(owner)]
    assert "Failed owner check: Barclays" in titles
    assert "Lost Mode switched on automatically" in titles
    guard = next(a for a in alerts(owner) if a["kind"] == "guard")
    assert guard["severity"] == "critical" and "photo" in guard["body"]


def test_automatic_lost_mode_can_be_turned_off(device, owner):
    settings = owner.get("/api/settings").json()
    settings.pop("ntfy_token_set")
    settings["auto_lost_on_guard_fail"] = 0
    owner.put("/api/settings", json=settings)
    reply = device.checkin(events=[event("guard_failed", app="Monzo")])
    assert reply["config"]["mode"] == "normal"
    assert "Failed owner check: Monzo" in [a["title"] for a in alerts(owner)]


def test_failed_check_inside_phonehome(device, owner):
    device.checkin(events=[event("guard_failed", context="phonehome")])
    assert "Failed owner check in PhoneHome" in [a["title"] for a in alerts(owner)]


def test_intruder_photo_is_attached_to_its_alert(device, owner):
    ev = event("guard_failed", app="Barclays", photo=True)
    device.checkin(events=[ev])
    response, nonce = device.upload(f"/api/device/photo/{ev['id']}", JPEG)
    assert response.status_code == 200, response.text
    device.verify_response(response, nonce)  # the reply is signed like every other one
    guard = next(a for a in alerts(owner) if a["kind"] == "guard")
    assert guard["photo_id"]
    assert sum(1 for a in alerts(owner) if a["photo_id"]) == 1  # not also on the automatic Lost Mode alert
    photo = owner.get(f"/api/photos/{guard['photo_id']}")
    assert photo.status_code == 200 and photo.content == JPEG
    assert photo.headers["content-type"] == "image/jpeg"
    assert photo.headers["cache-control"] == "no-store"


def test_photo_can_arrive_before_its_event(device, owner):
    ev = event("guard_failed", app="Barclays", photo=True)
    response, _ = device.upload(f"/api/device/photo/{ev['id']}", JPEG)
    assert response.status_code == 200
    device.checkin(events=[ev])
    guard = next(a for a in alerts(owner) if a["kind"] == "guard")
    assert guard["photo_id"]
    assert sum(1 for a in alerts(owner) if a["photo_id"]) == 1


def test_photo_upload_is_validated(device, owner):
    assert device.upload("/api/device/photo/not-valid!", JPEG)[0].status_code in (404, 422)
    assert device.upload("/api/device/photo/abcdef123456", b"<svg onload=alert(1)>")[0].status_code == 422
    assert device.upload("/api/device/photo/abcdef123456", b"\xff\xd8\xff" + bytes(1_600_000))[0].status_code == 413


def test_photo_upload_needs_a_valid_signature(device, owner):
    headers = device.signed_headers("/api/device/photo/abcdef123456", JPEG, device.device_id)
    tampered = JPEG.replace(b"JFIF", b"EVIL")
    assert owner.post("/api/device/photo/abcdef123456", content=tampered, headers=headers).status_code == 401


def test_photos_are_owner_only(device, owner):
    ev = event("guard_failed", app="Barclays", photo=True)
    device.checkin(events=[ev])
    device.upload(f"/api/device/photo/{ev['id']}", JPEG)
    photo_id = next(a for a in alerts(owner) if a["kind"] == "guard")["photo_id"]
    owner.cookies.clear()
    assert owner.get(f"/api/photos/{photo_id}").status_code == 401


def test_old_photos_are_deleted(device, owner, ctx):
    ev = event("guard_failed", app="Barclays", photo=True)
    device.checkin(events=[ev])
    device.upload(f"/api/device/photo/{ev['id']}", JPEG)
    row = ctx.db.one("SELECT id, file FROM photos")
    ctx.db.run("UPDATE photos SET ts = ? WHERE id = ?", (int(time.time()) - 40 * 86400, row["id"]))
    services.monitor_once(ctx)
    assert ctx.db.one("SELECT 1 FROM photos") is None
    assert not (services.photos_dir(ctx) / row["file"]).exists()
    assert next(a for a in alerts(owner) if a["kind"] == "guard")["photo_id"] is None


def test_guard_posture_checks(device, owner):
    device.checkin(status={"posture": {"owner_secret": False, "bank_guard": True}})
    states = {c["key"]: c["state"] for c in owner.get(f"/api/devices/{device.device_id}").json()["posture"]["checks"]}
    assert states["owner_secret"] == "fail" and states["bank_guard"] == "pass"


def test_new_fingerprint_is_a_critical_alert(device, owner):
    # A thief who knows the PIN adds their own fingerprint: the Keystore destroys the biometric key.
    reply = device.checkin(events=[event("biometrics_changed", source="background")])
    alert = next(a for a in alerts(owner) if a["kind"] == "biometrics")
    assert alert["severity"] == "critical"
    assert alert["title"] == "Fingerprint or face added on the phone"
    assert "owner pattern" in alert["body"]
    assert reply["config"]["mode"] == "normal"  # owners add fingerprints too, so it alerts rather than acting alone


def test_trusting_new_fingerprints_is_logged(device, owner):
    device.checkin(events=[event("biometrics_trusted", after_change=True)])
    alert = next(a for a in alerts(owner) if a["kind"] == "biometrics")
    assert alert["severity"] == "info" and alert["title"] == "New fingerprints trusted on the phone"


def test_biometric_key_posture(device, owner):
    def state(posture: dict) -> str | None:
        device.checkin(status={"posture": posture})
        checks = owner.get(f"/api/devices/{device.device_id}").json()["posture"]["checks"]
        return next((c["state"] for c in checks if c["key"] == "biometric_key"), None)

    assert state({"biometric_key": "ready", "biometrics_enrolled": True}) == "pass"
    assert state({"biometric_key": "changed", "biometrics_enrolled": True}) == "fail"
    assert state({"biometric_key": "missing", "biometrics_enrolled": True}) == "warn"
    assert state({"biometric_key": "missing", "biometrics_enrolled": False}) is None  # pattern only: nothing to flag
