#!/usr/bin/env python3
"""A pretend Android phone for demos and testing, no handset needed.

It speaks exactly the same signed protocol as the real app (an independent implementation of
docs/PROTOCOL.md), so it doubles as an end-to-end test of the server.

    python simulator/fake_phone.py --server http://localhost:8000 pair 123456
    python simulator/fake_phone.py run            # behave like a phone in someone's pocket
    python simulator/fake_phone.py theft          # scripted theft, great for a live demo

Requires the server's Python packages (httpx, cryptography).
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import secrets
import sys
import time
import uuid
from pathlib import Path
from typing import Any

import httpx
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

DEFAULT_STATE = Path(__file__).with_name(".fake_phone.json")
APP_VERSION = "1.0.0-sim"

# A walk from a café near King's Cross through Bloomsbury towards Holborn.
ROUTE = [
    (51.53072, -0.12392), (51.52986, -0.12321), (51.52838, -0.12405), (51.52672, -0.12532),
    (51.52477, -0.12681), (51.52291, -0.12804), (51.52102, -0.12719), (51.51958, -0.12497),
    (51.51846, -0.12233), (51.51736, -0.11978), (51.51655, -0.11757), (51.51562, -0.11524),
]


class ProtocolError(RuntimeError):
    pass


class FakePhone:
    def __init__(self, state_path: Path, server: str | None, http: httpx.Client | None = None) -> None:
        self.state_path = state_path
        self.state: dict[str, Any] = json.loads(state_path.read_text()) if state_path.exists() else {}
        if server:
            self.state["server"] = server.rstrip("/")
        self.http = http or httpx.Client(timeout=httpx.Timeout(10.0, read=70.0), follow_redirects=False)
        self.config: dict[str, Any] = {"mode": "normal", "heartbeat_seconds": 900, "poll_wait_seconds": 50}
        self.done_commands: list[int] = []
        self.pending_results: list[dict[str, Any]] = []
        self.position_index = 0.0
        self.sim_operator = ("23410", "O2 - UK")
        self.battery = 78.0

    # -- persistence -----------------------------------------------------------------
    def save(self) -> None:
        self.state_path.write_text(json.dumps(self.state, indent=2))

    @property
    def server(self) -> str:
        if "server" not in self.state:
            sys.exit("No server address yet: pass --server http://<laptop>:8000")
        return self.state["server"]

    def key(self) -> ec.EllipticCurvePrivateKey:
        if "private_key" not in self.state:
            key = ec.generate_private_key(ec.SECP256R1())
            self.state["private_key"] = key.private_bytes(
                serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
            ).decode()
        loaded = serialization.load_pem_private_key(self.state["private_key"].encode(), password=None)
        assert isinstance(loaded, ec.EllipticCurvePrivateKey)
        return loaded

    # -- signing -----------------------------------------------------------------------
    def _send(self, path: str, payload: dict[str, Any], device_id: str) -> tuple[httpx.Response, str]:
        return self._send_bytes(path, json.dumps(payload, separators=(",", ":")).encode(), device_id, "application/json")

    def _send_bytes(self, path: str, body: bytes, device_id: str, content_type: str) -> tuple[httpx.Response, str]:
        timestamp, nonce = str(int(time.time())), secrets.token_hex(16)
        canonical = "\n".join(["PH1-REQ", "POST", path, device_id, timestamp, nonce, hashlib.sha256(body).hexdigest()])
        signature = self.key().sign(canonical.encode(), ec.ECDSA(hashes.SHA256()))
        headers = {
            "Content-Type": content_type, "X-PH-Device": device_id, "X-PH-Timestamp": timestamp,
            "X-PH-Nonce": nonce, "X-PH-Signature": base64.b64encode(signature).decode(),
        }
        return self.http.post(self.server + path, content=body, headers=headers), nonce

    def upload_photo(self, event_uid: str, jpeg: bytes) -> None:
        """Send an intruder photo for an event (raw JPEG, signed; the event id is part of the signed path)."""
        response, nonce = self._send_bytes(f"/api/device/photo/{event_uid}", jpeg, self.state["device_id"], "image/jpeg")
        self._verified(response, nonce, self.state["device_id"])

    def _verified(self, response: httpx.Response, nonce: str, device_id: str) -> dict[str, Any]:
        if response.status_code != 200:
            raise ProtocolError(f"HTTP {response.status_code}: {response.text[:200]}")
        server_key = serialization.load_der_public_key(base64.b64decode(self.state["server_public_key"]))
        assert isinstance(server_key, ec.EllipticCurvePublicKey)
        canonical = "\n".join(["PH1-RES", device_id, nonce, hashlib.sha256(response.content).hexdigest()])
        try:
            server_key.verify(base64.b64decode(response.headers["X-PH-Signature"]), canonical.encode(), ec.ECDSA(hashes.SHA256()))
        except Exception as exc:  # noqa: BLE001 - any failure means "don't trust this reply"
            raise ProtocolError("Response signature check failed: ignoring this reply") from exc
        return response.json()

    def call(self, path: str, payload: dict[str, Any]) -> dict[str, Any]:
        response, nonce = self._send(path, payload, self.state["device_id"])
        data = self._verified(response, nonce, self.state["device_id"])
        self.config = data.get("config", self.config)
        return data

    # -- pairing -----------------------------------------------------------------------
    def pair(self, code: str, name: str) -> None:
        self.state.pop("device_id", None)
        public = self.key().public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        payload = {"code": code, "public_key": base64.b64encode(public).decode(), "name": name,
                   "model": "Simulated Pixel", "os_version": "Android 16 (simulator)", "app_version": APP_VERSION,
                   "key_level": "software"}
        response, nonce = self._send("/api/device/pair", payload, "new")
        if response.status_code != 200:
            sys.exit(f"Pairing failed: HTTP {response.status_code} {response.text[:200]}")
        data = response.json()
        self.state.update(device_id=data["device_id"], server_public_key=data["server_public_key"])
        self._verified(response, nonce, data["device_id"])  # proves our verification code agrees with the server
        self.save()
        print(f"Paired as {data['device_id']}")
        print(f"Server key fingerprint: {data['server_fingerprint']}  (compare with the dashboard)")

    # -- simulated sensors -------------------------------------------------------------
    def location(self) -> dict[str, Any]:
        i = min(self.position_index, len(ROUTE) - 1)
        a, b = ROUTE[int(i)], ROUTE[min(int(i) + 1, len(ROUTE) - 1)]
        f = i - int(i)
        lat, lon = a[0] + (b[0] - a[0]) * f, a[1] + (b[1] - a[1]) * f
        jitter = 0.00004
        return {"lat": round(lat + secrets.randbelow(100) / 100 * jitter - jitter / 2, 6),
                "lon": round(lon + secrets.randbelow(100) / 100 * jitter - jitter / 2, 6),
                "accuracy": float(8 + secrets.randbelow(10)), "speed": 1.3 if self.config.get("mode") == "lost" else 0.0,
                "provider": "gps", "time": int(time.time() * 1000)}

    def status(self, locked: bool = True) -> dict[str, Any]:
        return {
            "battery": {"level": int(self.battery), "charging": False},
            "network": {"type": "cellular", "metered": True},
            "sim": {"state": "ready", "operator": self.sim_operator[0], "operator_name": self.sim_operator[1], "country": "gb"},
            "screen": {"interactive": not locked, "locked": locked},
            "posture": {"screen_lock": True, "encrypted": True, "patch": "2026-11-05", "adb": False, "dev_options": True,
                        "key_level": "software", "battery_opt_exempt": True, "bg_location": True, "admin": True,
                        "usage_access": True, "notifications": True, "owner_secret": True, "bank_guard": True,
                        "biometric_key": "ready", "biometrics_enrolled": True},
            "app_version": APP_VERSION, "os": "Android 16 (simulator)", "model": "Simulated Pixel", "mode_ack": self.config.get("mode"),
        }

    @staticmethod
    def event(kind: str, location: dict[str, Any] | None = None, **data: Any) -> dict[str, Any]:
        ev: dict[str, Any] = {"id": str(uuid.uuid4()), "type": kind, "ts": int(time.time()), "data": data}
        if location:
            ev["location"] = location
        return ev

    # -- behaviour ---------------------------------------------------------------------
    def checkin(self, events: list[dict[str, Any]] | None = None, source: str = "heartbeat", locked: bool = True) -> dict[str, Any]:
        payload = {"status": self.status(locked), "location": self.location(), "location_source": source,
                   "events": events or [], "results": self.pending_results}
        data = self.call("/api/device/checkin", payload)
        self.pending_results = []
        self.handle(data.get("commands", []))
        return data

    def handle(self, commands: list[dict[str, Any]]) -> None:
        for cmd in commands:
            if cmd["id"] in self.done_commands:  # at-least-once delivery: never run a command twice
                self.pending_results.append({"id": cmd["id"], "status": "done", "detail": "Already done"})
                continue
            self.done_commands = (self.done_commands + [cmd["id"]])[-50:]
            kind, params = cmd["type"], cmd.get("params", {})
            if kind == "ring":
                print(f"  RING RING  (alarm at full volume for {params.get('seconds', 30)} s)")
                detail = f"Rang for {params.get('seconds', 30)} s"
            elif kind == "stop_ring":
                print("  Alarm stopped")
                detail = "Stopped"
            elif kind == "lock":
                print("  Screen locked")
                detail = "Locked"
            elif kind == "message":
                print(f"  Full-screen message: {params.get('text')!r}  {params.get('contact', '')}")
                detail = "Shown on screen"
            elif kind == "locate":
                print("  Fresh location requested")
                detail = "Location sent"
            else:
                self.pending_results.append({"id": cmd["id"], "status": "failed", "detail": f"Unknown command {kind}"})
                continue
            self.pending_results.append({"id": cmd["id"], "status": "done", "detail": detail})
            if kind == "locate":
                self.checkin(source="locate")
        if self.pending_results:
            data = self.call("/api/device/checkin", {"results": self.pending_results})
            self.pending_results = []
            self.handle(data.get("commands", []))

    def poll_once(self, wait: int) -> None:
        data = self.call("/api/device/poll", {"wait": wait})
        self.handle(data.get("commands", []))

    def run(self, speed: float) -> None:
        print(f"Simulated phone running against {self.server}. Ctrl+C to stop.")
        last_beat = 0.0
        previous_mode = None
        while True:
            try:
                lost = self.config.get("mode") == "lost"
                beat_every = self.config.get("heartbeat_seconds", 900) / speed
                if time.monotonic() - last_beat >= beat_every or self.config.get("mode") != previous_mode:
                    if lost:
                        self.position_index = min(self.position_index + 0.35, len(ROUTE) - 1)
                        self.battery = max(5.0, self.battery - 0.4)
                    data = self.checkin(source="lost" if lost else "heartbeat")
                    if data["config"]["mode"] != previous_mode:
                        print(f"Mode: {data['config']['mode']}")
                    previous_mode = data["config"]["mode"]
                    last_beat = time.monotonic()
                wait = int(min(self.config.get("poll_wait_seconds", 50), max(1, beat_every)))
                self.poll_once(wait)
            except (httpx.HTTPError, ProtocolError) as exc:
                print(f"  network problem: {exc}. Retrying in 5 s")
                time.sleep(5)

    def theft(self, pause: float, wait_for_lost: bool) -> None:
        """A scripted theft. Each step pauses so you can narrate it while the dashboard updates live."""
        def step(text: str) -> None:
            print(f"\n> {text}")
            time.sleep(pause)

        self.position_index = 0
        step("Phone left on a café table near King's Cross")
        self.checkin()
        step("Someone picks it up. They watched you type your PIN, but get it wrong twice first")
        for attempt in (1, 2):
            self.checkin(events=[self.event("failed_unlock", self.location(), attempts=attempt)])
            time.sleep(min(pause, 1.5))
        step("Third try works. Normal unlocks aren't reported, so nothing unusual yet")
        self.checkin(locked=False)
        step("They open your banking app. Bank Guard asks for your fingerprint first: no match")
        step("Next, your owner pattern. Three wrong tries: the phone locks and the front camera takes a photo")
        failed = self.event("guard_failed", self.location(), app="Barclays",
                            package="com.barclays.android.barclaysmobilebanking", photo=True)
        self.checkin(events=[failed])
        self.upload_photo(failed["id"], base64.b64decode(SIMULATED_PHOTO_JPEG))
        step("PhoneHome treats that as a theft: every linked service is told to stop trusting this phone, within a second")
        if self.config.get("mode") != "lost":
            if wait_for_lost:
                print("\n> Turn on Lost Mode in the dashboard now (waiting...)")
                while self.config.get("mode") != "lost":
                    self.poll_once(10)
            else:
                print("  (Lost Mode is off; the rest of the story still plays)")
        step("Lost Mode is on. They walk off towards Bloomsbury; the phone reports every 30 seconds")
        for _ in range(4):
            self.position_index += 1.1
            self.battery -= 1.5
            self.checkin(source="lost")
            time.sleep(min(pause, 2))
        step("They unlock it again and go into Settings to switch PhoneHome off. App Shield locks the screen instantly")
        self.checkin(events=[self.event("unlock_success", self.location()),
                             self.event("shield_block", self.location(), app="Settings", package="com.android.settings")],
                     locked=False)
        step("They swap the SIM card")
        self.position_index += 1.5
        self.sim_operator = ("23415", "Vodafone UK")
        self.checkin(source="lost")
        step("They power it off. The phone reports its last location on the way down")
        self.position_index += 1.2
        self.checkin(events=[self.event("shutdown", self.location())])
        print("\nThe phone is now silent. The dashboard flags it offline after about 3 minutes in Lost Mode.")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--server", help="server address, e.g. http://localhost:8000")
    parser.add_argument("--state", type=Path, default=DEFAULT_STATE, help="where to keep the simulated phone's key")
    sub = parser.add_subparsers(dest="command", required=True)
    pair = sub.add_parser("pair", help="pair with a 6-digit code from the dashboard")
    pair.add_argument("code")
    pair.add_argument("--name", default="Pixel (simulator)")
    run = sub.add_parser("run", help="behave like a phone: heartbeats, commands, Lost Mode")
    run.add_argument("--speed", type=float, default=1.0, help="speed up heartbeats, e.g. 10 = ten times faster")
    theft = sub.add_parser("theft", help="play a scripted theft scenario")
    theft.add_argument("--pause", type=float, default=4.0, help="seconds between story steps")
    theft.add_argument("--no-wait", action="store_true", help="don't wait for you to switch on Lost Mode")
    args = parser.parse_args()

    phone = FakePhone(args.state, args.server)
    if args.command == "pair":
        phone.pair(args.code, args.name)
        return
    if "device_id" not in phone.state:
        sys.exit("Pair first:  python simulator/fake_phone.py --server http://localhost:8000 pair <code>")
    try:
        if args.command == "run":
            phone.run(max(0.1, args.speed))
        else:
            phone.theft(max(0.0, args.pause), not args.no_wait)
    except KeyboardInterrupt:
        print("\nStopped.")
    except ProtocolError as exc:
        sys.exit(f"Server problem: {exc}")


# A clearly labelled stand-in for the front-camera photo the real app takes when the owner check fails.
SIMULATED_PHOTO_JPEG = (
    "/9j/4AAQSkZJRgABAQAAAQABAAD/2wBDAAwICQsJCAwLCgsODQwOEh4UEhEREiUbHBYeLCcuLisnKyoxN0Y7MTRCNCorPVM+QkhK"
    "Tk9OLztWXFVMW0ZNTkv/2wBDAQ0ODhIQEiQUFCRLMisyS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tL"
    "S0tLS0tLS0v/wAARCAFoAeADASIAAhEBAxEB/8QAGgABAQADAQEAAAAAAAAAAAAAAAECBAUDBv/EADwQAQABBAAEAgcFBwMEAwAA"
    "AAABAgMEEQUSITEUQRMVUlOhotEiM1FhcTJCcoGRsfAGI8E1NmLCQ+Hx/8QAGgEBAQADAQEAAAAAAAAAAAAAAAECAwQFBv/EAC0R"
    "AQABAgUDAgUFAQEAAAAAAAABAgMRFVGh0QQhMRJBEyJhcYEUMpGxweHw/9oADAMBAAIRAxEAPwD4VQbGK6VF8gNLCKAqbUFgCAWO"
    "6pCgLsggF7kBsFWEgBVRQWOokL5gqoQDIRYAVNL2BVYqCpIAmzZokEk2EgkosoBKKk9QQQ2AEpICSEgmkWUAJJQDskkgICAIvZNg"
    "mzaykggICgAoQAsLKL5AKigqpEqAACqigLCKChACqxhYBkIoLAigqsYUFWEAVU2sAJtUAlBJAJE7gIqAJMrCSCKhIE90kAQk2kwA"
    "CAISgKkhIIACIqSCCoCBIAAChACkCgLCLACwL5AiwALCpACqgDKBAGQhAMpDuAqwkkAsiKCrCAMoNpCgEibATaygCCAASCASCbBJ"
    "A2ioAgAIAICASgQAkyukBA2AeaSEggGgAAUhFgFABVRQXyIRYAVJWAFRYAWEWAWAAVUAVdsWUALCKAqQoKJCgeaooAIBKKkgSbEA"
    "QATsbVAJQJBAAGPdZASQARJUBJlFQAJQEkAEkAEAAEUCFIAU0AKbAFgIUBUAUggBV2iwAptAWFRQFEBVSFgCFCNz0BdkdXtax5q7"
    "9m3Rj00g0abdU9oZxYr/AAdCKYjtCg582K/wYVWqo8nTSaYnyBypiY7pLpV2KavJq3seaewNZGUxMd2IASgBKHcDYhsAEkCU2qAh"
    "K7SQSAAEACYRUkCezFkgEoSSCaAAkgPIBdpCgobAWJEWAUDQKIoKIoLAbAUDyBYEWAURQURYjc9AZU0zM6hu4+PrrUmLY1HNU3AS"
    "IiOygoAAAAExsAa2RjxVG6WhXRNM6l2Gtk2OaNx3Qc42sxqdSgISJIBIdwQJJ7AhIAhISCSigJ5AAkgAiKAkggLMdEgkA0BAKJKw"
    "CwbOwAqQuwXsQigvcTagKigbXyRQFRe4LAgCwGwFbOJa56tz2a9EbqiHVx6OSiAekRqNQoKAAAAAAAAAANDMs6nmhp7di7RFdEw5"
    "N2jlrmEGKBsBNrKAIqAJtUARUA0QAIiykgBtJgCSJDyBEUBNmxAUiQBRAFVIUBUAVUWAAAO8qHYF8iJIANr5ooKAAqKDYxKOavcu"
    "pEahpYFPTbdUAAAAAAAAAAAAHOzqOWrbotXOo3RsHN8gSUAEBUABJE2AGwEAASVQElRNgEyIAkKgAICmwAWEUBU7ALEkigBs2CkB"
    "sFAgBUUDSiAq90I6AyQInqDqYVOre2y8MP7qHuoAAAAAAAAAAAAPHKp3al7PLI+6kHImOsos95RAQQF2IACEgEibACUBUkJASTzJ"
    "AQ2AIqAdJAAABdCL5giwAEMmKwCp5igKgDIRQFQBViWK7BTYgMhAHVwqt22y0uH1dNN1QAAAAAAAAAAAAeOTOrUvZq51Wregcye8"
    "pKyiAbEkFYzKgIaABAAJkTzANmgEFQBFQDyRe8pICKQBslFAPNQAiABSEWAJIlUBQAWDYAoixILCSEAsAAuxFgGzg18tzUuq4dFX"
    "LVEuxYriu3Eg9AFAAAAAAAAAABzs+5urTfuVRTTMy49+vnrmUHmEpABJICLtABJVPMAJkARZQCQNgkgnmAKgILICBsA2AAeYAoAA"
    "AL5AAqKAogCgSCiKAu0AUAFbmFe5auWZ6NJlTMx1gHdidwNTEyIriKZ7ttQAAAAAAAABr5V+LdMxHcHhnX/3Yloea11TVVMyxQCJ"
    "NgEoqAAAgqSAi9kAAABNgSACG1TQCAABAAACoAokLAHmqKBCoAKhMAqp5ACgCoALAHkCiLoDSoAzt1zRO4dHGyeeNT3cx74n3kA6"
    "nMcyCi8xzIAvMcyALzHMgDzyMiLdP5uZduTcncy9879pqIKhsA2CbAkAA2SgEygQCygAd0VJA2SAISqAAAEiASmyTyBRFgCFTZAD"
    "JjKgLCAKmlANdAgBQAFQ2CqgAqR1lnTbqqnpAMTq96caqWdOJOuoNVW34Q8IDUjrL3xPvYZ+E693rYx+SvYNwBQAAAAABzs79tqu"
    "jk2PSVbePhPzQag2vCfmvhPzBqSjanEnyYVYtUA8DbOqzVT5MJjXcBDewBFQEXsaAQOygkob6qCBKQCptUAJAAACSeybUCFQAVFA"
    "AAWEUEUAAAWCfxIZ27dVc9IBjETL3t41Vfds2ceKI3Pd7xGgeNvGpp7vWKYjtDIUAAAAFp7otPcHoAAAAAAADCvuxZV92IAAAAJN"
    "MT3h5XMemp7ANC5izT+y16ommerrPG9Yprj80HNket2zVRLyBNgASQQAEgCAAeSKAiKACKAigIoACgEAAL5IbBYBAUNvSxbm5UC2"
    "bM3Ko/B0bdqKI7Fq3FFOoeigAAAAAAAAABuTcgBuTcgBuTcgBuTcgAAAAAAAAAADCuiK41Ln5FiaJ35OmwroiuNSDkEvbIszbq/J"
    "490EUAEJAJAAQAAADoJMAoABASCoqAogCgAdgIBlTE1TqHSxrUUU782vh2uaeaW+AAoAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA8r9"
    "uLlE/i5lyiaKph2GnmWunNCDRRUAA7gIqAEABKL3QCJUgBDzXaAobAIBQQFBIUAFojcxCPfFo5rkA38ejktw9UjpCqAAAAAAAAAA"
    "AAAAAAAAAAAAAAAAAAAAAADC5TzUTDMBx7lPLXMMG1m0ar21UA2bQFBAVFSAAAA2AAAAgKQAGlPIBNSbVAVvYNPm0IdPCjVANkBQ"
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABq5tO6NudMurlRu3Lkz3QANApoSQAARUUACAAAAJAg80UE2vkAAAEd3VxPuoct08P7q"
    "AbACgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAADyyPu5cmru62R93Lk1d5SQRdoAbABFQFNHYAABu+qM33Hz0/U9UZ3uPnp+r6ke"
    "FmV3SN+X0uUWNZ24fLeqM73Hz0/U9UZ3uPnp+r6kMyu6RvyZRY1nbh8t6ozfcfPT9T1Rne4+en6vqQzK7pG/JlFjWduHy3qjO9z8"
    "9P1PVGd7j56fq+pDMrukb8mUWNZ24fLeqM73Hz0/U9UZ3uPnp+r6kMyu6RvyZRY1nbh8vHCc73Hz0/Vv42DkUW9VW9T/ABQ7IZle"
    "0jfkyixrO3Dl+Ev+x8YPCX/Y+MOoGZXtI35Mosaztw5fhL/sfGDwl/2PjDqBmV7SN+TKLGs7cOX4S/7Hxg8Jf9j4w6gZle0jfkyi"
    "xrO3Dl+Ev+x8YPCX/Y+MOoGZXtI35Mosaztw5fhL/sfGDwl/2PjDqBmV7SN+TKLGs7cOX4S/7Hxg8Jf9j4w6gZle0jfkyixrO3Dl"
    "+Ev+x8YPCX/Y+MOoGZXtI35Mosaztw5fhL/sfGDwl/2PjDqBmV7SN+TKLGs7cOX4S/7Hxg8Jf9j4w6gZle0jfkyixrO3Dl+Ev+x8"
    "YPCX/Y+MOoGZXtI35Mosaztw5fhL/sfGDwl/2PjDqBmV7SN+TKLGs7cOX4S/7Hxg8Jf9j4w6gZle0jfkyixrO3Dl+Ev+x8YPCX/Y"
    "+MOoGZXtI35Mosaztw5fhL/sfGDwl/2PjDqBmV7SN+TKLGs7cOX4S/7Hxg8Jf9j4w6gZle0jfkyixrO3Dl+Ev+x8YPCX/Y+MOoGZ"
    "XtI35Mosaztw5fhL/sfGDwl/2PjDqBmV7SN+TKLGs7cOX4S/7Hxg8Jf9j4w6gZle0jfkyixrO3DkXsLIqomKbe5/ihzp4Tm7+5+e"
    "n6vqAzK9pG/JlFjWduHy/qjN9x89P1T1Rm+4+en6vqQzK7pG/JlFjWduHy3qjN9x89P1PVGd7j56fq+pDMrukb8mUWNZ24fLeqM7"
    "3Hz0/U9UZ3ufnp+r6kMyu6RvyZRY1nbh8t6ozvcfPT9T1Rne4+en6vqQzK7pG/JlFjWduHy88IzvcfPT9U9UZ3ufnp+r6kMyu6Rv"
    "yZRY1nbgY3Ob0dXJ+3qeX9WTGuJmmYpnVUx0n8JedHl60+Hy+PcxKZqp4lbvxkc3W5uejc/1BNE8OxfR1c1G45avxjTYycPiGVZm"
    "zduYs0T+9yzzGfwqu9gY+NYrp/2p6zXMxvo9b41ublFc1e+uMeNvs8P9Pdi1XRFPt5wwmZx+/f7tf/UFqb+XiWonU17pif1mHhk5"
    "dzOw7eL1i5apqqvb/wDGOjq52DcyM3FvUVURTZq3VEzO56x2et3BtcmTNmimm9fommapmeszDXR1FumiiJ7zG04t1zpbtdy5VHaJ"
    "8/WMI8fnt+XGn/tiP4//AGbPEf8At2x/Bb/tDZs8Mn1T4O9VHN1nmp6xE73Dwr4bnXsa3i3b1mLFGutMTzTEdmcXbc1Y+rxVM/hh"
    "Nm7TRh6fNER+fq1sr73g38NH/q+icvP4beu3cSvGm3EY8RqLkz5a12/R68vEq7d2m5OLE1UTFM0TV0n+f83Pdmm7RThMe/8AbpsR"
    "XZrrxpnvhtDi5kXM29lZ1uZ5ceqmKP0if8lv5+Pi5XDq8/0f+7Vbirm5p6T27dnri8CxqcemnItxXd/eqiqrRj8OyLfC72JXXbma"
    "t8kxM6j9ejoqv28Y9FWHpmI07f74xctHTXcKviU4+qJnX5vb27ecHnwrBx/AW8n0f+9y1Tzc0/nHbs5vDLeLXYqm/hZGRVzdKrVM"
    "zERqOnSX0GFjV4/D6MeuaZrimY3HbrMtLBwuJYNqbdqrEmmaub7U1b/zolPUY/E+b37d5jt3WrpsItfJ4jv2ie+Eezz/ANRxTTg4"
    "1NNM00xVqInyjScTw6OG2acnCqqtVU1RE080zE/1bfFcG/n4tmiKrcXKZ3X1nW9ddML+BmZ00U5l61Tapnc02onr/VLV2mKKImrt"
    "EzjGvLK9ZqquVzFHeYjCdPz7Ojj3PTWLdzWuemKtfrD529TZr43kxfx7uRTrpTbiZmJ6dekvpaaYppimmNREaiHPx8G7a4rfyqqq"
    "Jt3KdRETO/L6Ofp7tNua58du38unqrNV2LdPnv3/AIamfRao4HXFixcsUTXE8lyJid7/ADaNEWJqwo4fVVGTOvSamYjfTff+fZ3u"
    "KYteZh1Wbc0xVMxO6uzWy+F13sPGot1UU5FimmIr3OukOmz1FEU4VT5mf699XJ1HS1zXM0x2iI9tJ9tJefF7ty9xDGwaa6qLdepr"
    "mmdTPWfo8uJ49PCfQ5GHNVH2uWqnmmYqbubw+5lRYvRcpt5VqI+1HWmZed3h+Vm3Lfjrtr0Vud8lqJ+1+u2Nu7RTFPzdoxxjXlne"
    "s3Kpr+XGqcPTOnGG7Q4tFy5xaiqx0uRaiun+W5eleTTl8W4fep/eo6x+E7ncOhXg3J4vby4mj0dNHLrc77T9WtRweu1xSnItVURZ"
    "irm5Zmdx8GdN61NMRM94p57f011dPeiuaojtNX9YTj/bDj2Dj2sWvIot6u1VxM1c0+fdni1cN4bFmuufR367UTM/ancT8O8NziuJ"
    "Xm4k2rc0xVzRO6p6PSjDszZtU37Nq5XRRFO5pie0fm0RfibMU11T5nxPs6J6aY6iqu3TEdowxjtj3x/LncVv15GbjYdu5VRauxFV"
    "U09JmJ//ABvY/DMbGu03LMV01U/+czE/qw4hw7xNVq7Zr9FetfsTrp+jK1TxHnib1ePyxE9KIn7U66b32Sa4m1EUVYaxryzptzF6"
    "qq5Tj3jCdOHK4pRXxLOv0W5+zi25/nPnH+fg3IyfFf6fuVzO6otzTV+sJicEtRRVOdTTdvVVTPNTVVr/AILPC71mzmWKKrfor2/R"
    "xufs/r0/D+zfVcszEURP7ZjD/eXNRavxVVXNP74nH/OPdz+G5dXDbFU19aL9ua7f8UTrT04Lars8XqpuzuubXNVv8Z1P/LqY3Dbc"
    "YdizlUU3KrMzMTEzre9pbwblPF7uXNVHo66OWI3O+0fQr6m3V8SI8zE/nTZKOku0/CmfETHbTGO+P5cbFox68rL8RiX8jVfT0UTP"
    "L1nvqYbPHKaKOGYsWrdVqjm6UV946T3bGNg5+Hev12KsaYvVb+3NXTrP4fq9OI4OVn4lqiqqzF6mqZq1M8v8mc36fjU1ert9/pow"
    "p6euOnrp9PzTj7fXX3aONFieLWI4XVVFuI3c6zrXn3bfHa5vVY+FRP2r1cTV+Uf5/Z68Q4fcvZNnJxaqKL1uevNuIqj+TGvhU5XE"
    "Ll/Miiu1NOqKKap3H9vz/q1fFtzVTcmfEfecf9bfg3aaK7UU+Z+0Yb4ae7DgNc2pyMK5P2rNczH5x/n925xX/p2R/BLWt8KnF4jb"
    "v4nJRZ5dV0TVO5/T4f0bubZqyMS7aomIqrpmI32aLtVE3ouUz2nCZ/102aLlPT1W6o7xjEfb24fNcmJRwii9RXFOZv8Adr6/tfh5"
    "dGzn3LkXOF3btNVVyIiqqIjrPWPL8XU4dw63jY1um9as1Xqd7rinfn+OtseIYN3JzMW9RVRFNmqJqiZnc9Yno6v1VE3cJ8Yz3n6x"
    "4j6OP9HcizjEYTMU9o+k+Z+rncWyvE5GH/sX7XLX/wDLRy76x2e+VNWdxrwdddVNi3G5pidc3Tf/AC2uKYN3Mu41duqiItVTNXNM"
    "/l2/oZnD7leXTl4tym3fpjUxVHSphTet+mmI7ThP4nFsrsXfXXM94xpmfrER3aeTR6p4jjeGqqi1enVVuZmY7/8A2vHsHHtYteRR"
    "b1dqriZq5p8+7Zo4ffv5lvJzrlufR/sUW4nW/wCb24riV5uJNq3NMVc0TuqeiRfim5R83f3nXvus9PNVq5Hp7T+2NO3to05sWeH8"
    "L8Zj2+W/NqmObcz1nXkxxOGW8nh8X7tddWRcpmqLnPPSfJ0vC03MCnGu9Y9HFM6/KPJpW8HiFjHnGtX7M2esRVVE80RKU3vVTOFW"
    "FWPmdP8A3stfT+mqMaMafT4jXX/rPgGVcycOfSzNVVurl5p7zDptbh+HRg48WqJ5p3uqr8ZbLkv1U1XKpo8O7pqa6LVNNzzgANTe"
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA//2Q=="
)


if __name__ == "__main__":
    main()
