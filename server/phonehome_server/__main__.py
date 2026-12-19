"""Run the server:  python -m phonehome_server [--lan] [--port 8000]"""

from __future__ import annotations

import argparse
import logging
import socket

import uvicorn

from . import __version__
from .config import load_settings
from .main import create_app


def _lan_ip() -> str | None:
    """Best guess at this computer's address on the local network (no packets are sent)."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.connect(("192.0.2.1", 9))  # TEST-NET-1, never routed
            return probe.getsockname()[0]
    except OSError:
        return None


def main() -> None:
    settings = load_settings()
    parser = argparse.ArgumentParser(prog="python -m phonehome_server", description="PhoneHome server")
    parser.add_argument("--host", default=settings.host, help="address to listen on (default: %(default)s)")
    parser.add_argument("--port", type=int, default=settings.port, help="port (default: %(default)s)")
    parser.add_argument("--lan", action="store_true",
                        help="listen on all interfaces so a phone on the same Wi-Fi can connect")
    args = parser.parse_args()
    host = "0.0.0.0" if args.lan else args.host  # nosec B104 - only when the user asks for LAN access

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)-7s %(name)s: %(message)s")
    app = create_app(settings)

    print(f"\nPhoneHome {__version__}")
    print(f"  Dashboard on this laptop:   http://localhost:{args.port}")
    if host == "0.0.0.0":  # nosec B104
        ip = _lan_ip()
        if ip:
            print(f"  Server URL for your phone:  http://{ip}:{args.port}   (same Wi-Fi, debug app build)")
    else:
        print("  Only this computer can connect. Add --lan to let a phone on your Wi-Fi reach it.")
    print()

    uvicorn.run(app, host=host, port=args.port, proxy_headers=True,
                forwarded_allow_ips=settings.forwarded_allow_ips, log_level="info")


if __name__ == "__main__":
    main()
