"""Run Demo Bank.

    DEMOBANK_CLIENT_ID=phc_... DEMOBANK_CLIENT_SECRET=... python -m demobank

The client ID and secret come from PhoneHome: Theft signals > Link a service. Prefer the
environment variables for the secret, so it doesn't show up in the process list.
"""

from __future__ import annotations

import argparse
import logging
import os

import uvicorn

from .app import DEMO_PASSWORD, create_app
from .receiver import ReceiverConfig


def main() -> None:
    env = os.environ.get
    parser = argparse.ArgumentParser(description="Demo Bank: a pretend bank that listens to PhoneHome theft signals")
    parser.add_argument("--transmitter", default=env("DEMOBANK_TRANSMITTER", "http://127.0.0.1:8000"),
                        help="the PhoneHome server (default: %(default)s)")
    parser.add_argument("--client-id", default=env("DEMOBANK_CLIENT_ID", ""))
    parser.add_argument("--client-secret", default=env("DEMOBANK_CLIENT_SECRET", ""))
    parser.add_argument("--host", default=env("DEMOBANK_HOST", "127.0.0.1"))
    parser.add_argument("--port", type=int, default=int(env("DEMOBANK_PORT", "8100")))
    parser.add_argument("--public-url", default=env("DEMOBANK_PUBLIC_URL", ""),
                        help="address PhoneHome uses to push signals here (default: http://HOST:PORT)")
    parser.add_argument("--delivery", choices=["push", "poll"], default=env("DEMOBANK_DELIVERY", "push"))
    parser.add_argument("--email", default=env("DEMOBANK_EMAIL", "dhairya@example.com"),
                        help="the demo customer's email; must match the email given when linking in PhoneHome")
    parser.add_argument("--password", default=env("DEMOBANK_PASSWORD", DEMO_PASSWORD))
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(message)s")
    config = None
    if args.client_id and args.client_secret:
        public_url = args.public_url or f"http://{args.host}:{args.port}"
        config = ReceiverConfig(args.transmitter, args.client_id, args.client_secret, public_url, args.delivery)
    else:
        print("No client ID and secret given: Demo Bank runs, but isn't linked to PhoneHome.\n"
              "Link it in the PhoneHome dashboard (Theft signals > Link a service) and restart with them.")
    print(f"Demo Bank on http://{args.host}:{args.port}  (customer: {args.email} / {args.password})")
    uvicorn.run(create_app(config, args.email, args.password), host=args.host, port=args.port, log_level="warning")


if __name__ == "__main__":
    main()
