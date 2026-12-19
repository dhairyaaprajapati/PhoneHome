#!/usr/bin/env python3
"""One-command demo of the Theft Signal Network.

Starts PhoneHome and Demo Bank on this computer, links them with the OpenID Shared Signals
standard, signs the demo customer in to Demo Bank (as if on the phone), then plays the simulated
theft. Open the two pages it prints and watch the bank throw the thief out the moment Bank Guard
fails.

    python demo/theft_signals_demo.py               # keeps running afterwards so you can look around
    python demo/theft_signals_demo.py --pause 3     # slower, for narrating to an audience
    python demo/theft_signals_demo.py --exit        # run once and stop (used by the tests)

On Windows, double-click Start-PhoneHome-Demo.bat in the demo folder instead: it sets everything up the first time.

Needs the server's Python packages (pip install -r server/requirements.txt).
"""

from __future__ import annotations

import argparse
import contextlib
import importlib.util
import io
import os
import socket
import subprocess  # nosec B404 - starts this project's own two servers
import sys
import tempfile
import time
import webbrowser
from pathlib import Path
from typing import Any

import httpx

ROOT = Path(__file__).resolve().parents[1]
CUSTOMER_PASSWORD = "demo-password"  # nosec B105 - the pretend customer of a pretend bank, local demo only


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def ensure_free(port: int) -> int:
    """A fixed port must be free: otherwise an earlier demo would answer instead of this one."""
    with socket.socket() as sock:
        try:
            sock.bind(("127.0.0.1", port))
        except OSError:
            raise RuntimeError(f"Port {port} is already in use. Is an earlier demo still running? Close its window"
                               " (or press Ctrl+C in it), or pick other ports with --phonehome-port and --bank-port.") from None
    return port


def wait_for(check, what: str, timeout: float = 30.0, interval: float = 0.1) -> Any:  # noqa: ANN001
    deadline = time.monotonic() + timeout
    last_error: Exception | None = None
    while time.monotonic() < deadline:
        try:
            result = check()
            if result:
                return result
        except (httpx.HTTPError, KeyError, ValueError, IndexError, FileNotFoundError) as exc:
            last_error = exc
        time.sleep(interval)
    raise RuntimeError(f"Timed out waiting for {what}" + (f" ({last_error})" if last_error else ""))


def load_simulator():  # noqa: ANN201
    spec = importlib.util.spec_from_file_location("fake_phone", ROOT / "simulator" / "fake_phone.py")
    assert spec is not None and spec.loader is not None  # nosec B101
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Demo:
    """The demo in steps, so a script (or a screenshot tool) can pause between them."""

    def __init__(self, data: Path | None = None, phonehome_port: int = 0, bank_port: int = 0, quiet: bool = False,  # nosec B107 - demo-only defaults
                 username: str = "dhairya", password: str = "theft-signal-demo", email: str = "dhairya@example.com") -> None:
        self.data = data or Path(tempfile.mkdtemp(prefix="phonehome-demo-"))
        self.data.mkdir(parents=True, exist_ok=True)
        self.phonehome_url = f"http://127.0.0.1:{ensure_free(phonehome_port) if phonehome_port else free_port()}"
        self.bank_url = f"http://127.0.0.1:{ensure_free(bank_port) if bank_port else free_port()}"
        self.username, self.password, self.email = username, password, email
        self.quiet = quiet
        self.processes: list[subprocess.Popen[bytes]] = []
        self.owner = httpx.Client(base_url=self.phonehome_url, timeout=15)
        self.bank = httpx.Client(base_url=self.bank_url, timeout=15)
        self.customer = httpx.Client(base_url=self.bank_url, timeout=15)
        self.phone: Any = None

    def say(self, text: str = "") -> None:
        if not self.quiet:
            print(text, flush=True)

    def _start(self, command: list[str], cwd: Path, env: dict[str, str], log_name: str) -> None:
        log = (self.data / log_name).open("wb")
        self.processes.append(subprocess.Popen(command, cwd=cwd, env={**os.environ, **env}, stdout=log, stderr=subprocess.STDOUT))  # nosec B603

    def start_phonehome(self) -> None:
        port = self.phonehome_url.rsplit(":", 1)[1]
        self._start([sys.executable, "-m", "phonehome_server", "--port", port], ROOT / "server",
                    {"PHONEHOME_DATA_DIR": str(self.data / "phonehome"), "PHONEHOME_MONITOR_INTERVAL": "2"}, "phonehome.log")
        wait_for(lambda: self.owner.get("/api/status").status_code == 200, "PhoneHome to start")
        token = wait_for(lambda: (self.data / "phonehome" / "SETUP_TOKEN.txt").read_text().strip(), "the setup token")
        response = self.owner.post("/api/setup", json={"token": token, "username": self.username, "password": self.password})
        response.raise_for_status()
        self.owner.headers["X-CSRF-Token"] = response.json()["csrf_token"]
        self.owner.put("/api/settings", json={"owner_email": self.email}).raise_for_status()
        self.say(f"PhoneHome dashboard:  {self.phonehome_url}   (log in as {self.username} / {self.password})")

    def start_bank(self) -> None:
        link = self.owner.post("/api/signals/services", json={"name": "Demo Bank", "subject_email": self.email}).json()
        port = self.bank_url.rsplit(":", 1)[1]
        self._start([sys.executable, "-m", "demobank", "--port", port], ROOT / "demobank", {
            "DEMOBANK_TRANSMITTER": self.phonehome_url, "DEMOBANK_CLIENT_ID": link["client_id"],
            "DEMOBANK_CLIENT_SECRET": link["client_secret"], "DEMOBANK_EMAIL": self.email,
        }, "demobank.log")
        wait_for(lambda: self.bank.get("/api/desk").json()["receiver"]["verified_at"], "Demo Bank to verify its stream")
        self.say(f"Demo Bank:            {self.bank_url}   (linked over Shared Signals, stream verified;"
                 f" customer {self.email} / {CUSTOMER_PASSWORD})")

    def sign_in_customer(self) -> None:
        """The customer is signed in to their bank on the phone that's about to be stolen."""
        self.customer.post("/api/login", json={"email": self.email, "password": CUSTOMER_PASSWORD}).raise_for_status()

    def pair_phone(self) -> None:
        simulator = load_simulator()
        self.phone = simulator.FakePhone(self.data / "phone.json", self.phonehome_url)
        code = self.owner.post("/api/pairing-codes").json()["code"]
        with contextlib.redirect_stdout(io.StringIO() if self.quiet else sys.stdout):
            self.phone.pair(code, "Pixel 10 Pro (simulator)")

    def play_theft(self, pause: float) -> None:
        with contextlib.redirect_stdout(io.StringIO() if self.quiet else sys.stdout):
            self.phone.theft(pause=pause, wait_for_lost=False)

    def summary(self) -> dict[str, Any]:
        incident = wait_for(
            lambda: next((i for i in self.owner.get("/api/signals").json()["incidents"]
                          if i["level"] == "high" and i["seconds_to_contain"] is not None), None),
            "the theft signals to be delivered", timeout=20)
        account = self.customer.get("/api/account")
        desk = self.bank.get("/api/desk").json()
        return {
            "incident": incident,
            "bank_session_revoked": account.status_code == 401 and bool(account.json()["detail"]["revoked"]),
            "bank": {key: desk[key] for key in ("risk", "card_frozen", "sms_resets", "sessions")},
            "bank_actions": [e["text"] for e in desk["receiver"]["log"] if e["kind"] == "action"],
            "urls": {"phonehome": self.phonehome_url, "demobank": self.bank_url}, "data": str(self.data),
        }

    def print_summary(self, summary: dict[str, Any]) -> None:
        incident = summary["incident"]
        self.say("\nTheft Signal Network")
        self.say(f"  Trigger:   {incident['reason']}")
        self.say(f"  Contained: every linked service had the signal {incident['seconds_to_contain'] * 1000:.0f} ms after PhoneHome raised it")
        for delivery in incident["deliveries"]:
            timing = f"{delivery['seconds'] * 1000:.0f} ms" if delivery["seconds"] is not None else "-"
            self.say(f"    {delivery['target']:<12} {delivery['event']:<30} {delivery['status']:<10} {timing}")
        self.say("  Demo Bank:")
        for action in reversed(summary["bank_actions"]):
            self.say(f"    - {action}")
        self.say(f"  The banking session on the phone was ended: {summary['bank_session_revoked']}")

    def wait_while_running(self) -> None:
        self.say(f"\nStill running. Look around, then press Ctrl+C to stop. Logs and data: {self.data}")
        with contextlib.suppress(KeyboardInterrupt):
            while all(p.poll() is None for p in self.processes):
                time.sleep(1)

    def stop(self) -> None:
        for process in self.processes:
            process.terminate()
        for process in self.processes:
            with contextlib.suppress(subprocess.TimeoutExpired):
                process.wait(timeout=10)


def run(args: argparse.Namespace) -> dict[str, Any]:
    demo = Demo(Path(args.data) if args.data else None, args.phonehome_port, args.bank_port, args.quiet,
                args.username, args.password, args.email)
    try:
        demo.start_phonehome()
        demo.start_bank()
        demo.sign_in_customer()
        demo.pair_phone()
        if getattr(args, "open", False):
            webbrowser.open(demo.phonehome_url)
            webbrowser.open(demo.bank_url)
        if not args.exit and sys.stdin.isatty():
            demo.say("\nReady. Put the two pages side by side:")
            demo.say(f"  1. PhoneHome dashboard  {demo.phonehome_url}   log in as {demo.username} / {demo.password}")
            demo.say(f"  2. Demo Bank            {demo.bank_url}   click Sign in (the customer's details are filled in):")
            demo.say("     that's the banking app on the phone that's about to be stolen.")
            input("\nPress Enter here to start the theft... ")
        elif args.pause:
            demo.say("\nOpen both pages now. The theft starts in a few seconds...")
            time.sleep(max(args.pause, 3))
        demo.play_theft(args.pause)
        summary = demo.summary()
        demo.print_summary(summary)
        if not args.exit:
            demo.wait_while_running()
        return summary
    finally:
        demo.stop()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--pause", type=float, default=2.0, help="seconds between story steps (default %(default)s)")
    parser.add_argument("--exit", action="store_true", help="stop once the story has played")
    parser.add_argument("--quiet", action="store_true")
    parser.add_argument("--open", action="store_true", help="open the dashboard and Demo Bank in your browser")
    parser.add_argument("--data", help="folder for the servers' data and logs (default: a new temporary folder)")
    parser.add_argument("--phonehome-port", type=int, default=0)
    parser.add_argument("--bank-port", type=int, default=0)
    parser.add_argument("--username", default="dhairya")
    parser.add_argument("--password", default="theft-signal-demo")
    parser.add_argument("--email", default="dhairya@example.com")
    args = parser.parse_args()
    try:
        summary = run(args)
    except (RuntimeError, httpx.HTTPError) as exc:
        print(f"Demo failed: {exc}", file=sys.stderr)
        return 1
    return 0 if summary["bank_session_revoked"] else 1


if __name__ == "__main__":
    sys.exit(main())
