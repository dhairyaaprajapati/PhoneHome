"""End to end: the phone simulator (an independent implementation of the protocol) against the real app."""

from __future__ import annotations

import importlib.util
from pathlib import Path

SIMULATOR = Path(__file__).resolve().parents[2] / "simulator" / "fake_phone.py"


def load_simulator():
    spec = importlib.util.spec_from_file_location("fake_phone", SIMULATOR)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def test_scripted_theft_end_to_end(owner, tmp_path):
    fake_phone = load_simulator()
    phone = fake_phone.FakePhone(tmp_path / "phone.json", "http://testserver", http=owner)
    phone.pair(owner.post("/api/pairing-codes").json()["code"], "Pixel (simulator)")
    phone.theft(pause=0, wait_for_lost=False)

    device = owner.get("/api/devices").json()["devices"][0]
    assert device["mode"] == "lost"  # switched on by the failed Bank Guard check
    assert device["sim"]["operator"] == "23415"
    alerts = owner.get("/api/alerts").json()["alerts"]
    titles = {a["title"] for a in alerts}
    for expected in ("Wrong screen-lock PIN (2 failed attempts)", "Failed owner check: Barclays",
                     "Lost Mode switched on automatically", "Unlocked during Lost Mode", "Blocked: Settings",
                     "SIM card changed", "Phone is switching off"):
        assert expected in titles
    guard = next(a for a in alerts if a["title"] == "Failed owner check: Barclays")
    photo = owner.get(f"/api/photos/{guard['photo_id']}")
    assert photo.status_code == 200 and photo.content.startswith(b"\xff\xd8\xff")
    detail = owner.get(f"/api/devices/{device['id']}").json()
    assert len(detail["path"]) >= 8  # the walk away from the café is on the map


def test_simulator_runs_commands(owner, tmp_path):
    fake_phone = load_simulator()
    phone = fake_phone.FakePhone(tmp_path / "phone.json", "http://testserver", http=owner)
    phone.pair(owner.post("/api/pairing-codes").json()["code"], "Pixel (simulator)")
    device_id = phone.state["device_id"]
    for command in ({"type": "ring", "params": {"seconds": 10}}, {"type": "lock"}, {"type": "locate"}):
        owner.post(f"/api/devices/{device_id}/commands", json=command)
    phone.poll_once(0)
    history = owner.get(f"/api/devices/{device_id}").json()["commands"]
    assert [c["status"] for c in history] == ["done", "done", "done"]
