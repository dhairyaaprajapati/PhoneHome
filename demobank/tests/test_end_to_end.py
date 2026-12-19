"""The whole Theft Signal Network on real sockets: PhoneHome and Demo Bank as separate servers,
the phone simulator playing the theft, and the bank throwing the thief out."""

from __future__ import annotations

import argparse
import importlib.util
from pathlib import Path

DEMO = Path(__file__).resolve().parents[2] / "demo" / "theft_signals_demo.py"


def test_theft_signal_reaches_the_bank(tmp_path):
    spec = importlib.util.spec_from_file_location("theft_signals_demo", DEMO)
    demo = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(demo)
    args = argparse.Namespace(pause=0.0, exit=True, quiet=True, open=False, data=str(tmp_path), phonehome_port=0, bank_port=0,
                              username="dhairya", password="theft-signal-demo", email="dhairya@example.com")
    summary = demo.run(args)

    assert summary["bank_session_revoked"] is True
    assert summary["bank"] == {"risk": "HIGH", "card_frozen": True, "sms_resets": False, "sessions": []}
    incident = summary["incident"]
    assert incident["trigger"] == "bank_guard_failed"
    assert [d["status"] for d in incident["deliveries"]] == ["delivered"] * 4
    assert incident["seconds_to_contain"] < 2.0
