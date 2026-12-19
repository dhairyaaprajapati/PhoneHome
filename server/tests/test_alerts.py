from __future__ import annotations

import time

from phonehome_server import services

from .conftest import event


def alert_titles(owner) -> list[str]:
    return [a["title"] for a in owner.get("/api/alerts").json()["alerts"]]


def test_events_raise_alerts_and_are_idempotent(device, owner):
    shutdown = event("shutdown")
    shutdown["location"] = {"lat": 51.5, "lon": -0.12, "accuracy": 8.0}
    device.checkin(events=[shutdown])
    device.checkin(events=[shutdown])  # re-sent after a lost response
    titles = alert_titles(owner)
    assert titles.count("Phone is switching off") == 1
    detail = owner.get(f"/api/devices/{device.device_id}").json()
    assert detail["path"][-1]["source"] == "event:shutdown"


def test_failed_unlocks_and_automatic_lost_mode(device, owner):
    settings = owner.get("/api/settings").json()
    settings["auto_lost_failed_unlocks"] = 3
    settings.pop("ntfy_token_set")
    assert owner.put("/api/settings", json=settings).status_code == 200
    device.checkin(events=[event("failed_unlock", attempts=1), event("failed_unlock", attempts=2)])
    assert owner.get("/api/devices").json()["devices"][0]["mode"] == "normal"
    reply = device.checkin(events=[event("failed_unlock", attempts=3)])
    assert reply["config"]["mode"] == "lost"
    assert "Lost Mode switched on automatically" in alert_titles(owner)


def test_unlock_during_lost_mode_is_critical(device, owner):
    device.checkin(events=[event("unlock_success")])
    assert "Unlocked during Lost Mode" not in alert_titles(owner)  # normal unlocks are not alerts
    owner.post(f"/api/devices/{device.device_id}/lost-mode", json={"enabled": True})
    device.checkin(events=[event("unlock_success")])
    alerts = owner.get("/api/alerts").json()["alerts"]
    assert alerts[0]["title"] == "Unlocked during Lost Mode" and alerts[0]["severity"] == "critical"


def test_sim_swap_detection(device, owner):
    device.checkin(status={"sim": {"state": "ready", "operator": "23410", "operator_name": "O2"}})
    device.checkin(status={"sim": {"state": "ready", "operator": "23415", "operator_name": "Vodafone"}})
    assert "SIM card changed" in alert_titles(owner)
    device.checkin(status={"sim": {"state": "absent"}})
    assert "SIM card removed" in alert_titles(owner)


def test_shield_block_alert(device, owner):
    owner.post(f"/api/devices/{device.device_id}/lost-mode", json={"enabled": True})
    device.checkin(events=[event("shield_block", app="Barclays", package="com.barclays.android.barclaysmobilebanking")])
    alerts = owner.get("/api/alerts").json()["alerts"]
    assert alerts[0]["title"] == "Blocked: Barclays" and alerts[0]["severity"] == "critical"


def test_offline_and_back_online(device, owner, ctx):
    ctx.db.run("UPDATE devices SET last_seen = ? WHERE id = ?", (int(time.time()) - 3600, device.device_id))
    services.monitor_once(ctx)
    assert owner.get("/api/devices").json()["devices"][0]["online"] is False
    assert "Phone went offline" in alert_titles(owner)
    device.poll()
    assert owner.get("/api/devices").json()["devices"][0]["online"] is True
    assert "Back online" in alert_titles(owner)


def test_lost_mode_offline_alert_is_faster(device, owner, ctx):
    owner.post(f"/api/devices/{device.device_id}/lost-mode", json={"enabled": True})
    ctx.db.run("UPDATE devices SET last_seen = ? WHERE id = ?", (int(time.time()) - 200, device.device_id))
    services.monitor_once(ctx)
    alerts = owner.get("/api/alerts").json()["alerts"]
    assert alerts[0]["title"] == "Phone went offline" and alerts[0]["severity"] == "critical"


def test_low_battery_alert_once_in_lost_mode(device, owner):
    owner.post(f"/api/devices/{device.device_id}/lost-mode", json={"enabled": True})
    device.checkin(status={"battery": {"level": 12, "charging": False}})
    device.checkin(status={"battery": {"level": 11, "charging": False}})
    assert sum(t.startswith("Battery low") for t in alert_titles(owner)) == 1


def test_posture_checks(device, owner):
    device.checkin(status={"posture": {"screen_lock": True, "encrypted": True, "adb": True, "key_level": "strongbox",
                                       "patch": "2020-01-01", "bg_location": True, "admin": True}})
    posture = owner.get(f"/api/devices/{device.device_id}").json()["posture"]
    states = {check["key"]: check["state"] for check in posture["checks"]}
    assert states["screen_lock"] == "pass" and states["key"] == "pass"
    assert states["adb"] == "fail" and states["patch"] == "fail"


def test_retention_purges_old_locations(device, owner, ctx):
    old_ms = int((time.time() - 40 * 86400) * 1000)
    device.checkin(location={"lat": 51.0, "lon": 0.0, "time": old_ms})
    device.checkin(location={"lat": 52.0, "lon": 0.1})
    services.monitor_once(ctx)
    rows = ctx.db.all("SELECT lat FROM locations")
    assert [r["lat"] for r in rows] == [52.0]


def test_settings_hide_secrets(owner):
    payload = {"ntfy_url": "https://ntfy.sh/my-secret-topic", "ntfy_token": "tk_secret", "webhook_url": "",
               "retention_days": 30, "offline_minutes": 5, "auto_lost_failed_unlocks": 0,
               "default_lost_message": "Lost phone", "default_lost_contact": ""}
    saved = owner.put("/api/settings", json=payload).json()
    assert saved["ntfy_token_set"] is True and "ntfy_token" not in saved
    bad = owner.put("/api/settings", json={**payload, "webhook_url": "file:///etc/passwd"})
    assert bad.status_code == 422
