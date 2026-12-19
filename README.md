# PhoneHome

A self-hosted anti-theft system for Android. The phone reports to a server you run yourself, and you control it from your laptop: find it, ring it, lock it, or put it in Lost Mode.

I started this because of one situation that most phone security doesn't handle: someone watches you type your PIN, then takes the phone. With the PIN they can open your banking apps, and your email and texts give them the reset codes for everything else. So on top of the usual tracking, PhoneHome does two things:

- **Bank Guard** asks for your fingerprint before a banking app opens, with no PIN fallback. The backup is a separate owner pattern the thief hasn't seen.
- **Theft signals.** When there's evidence the phone has been stolen, the server tells your bank and other linked services to stop trusting it, using the OpenID Shared Signals (SSF) and CAEP standards. Your sessions end, cards get frozen and reset codes stop going to the phone.

## Live demo

https://dhairyaaprajapati.github.io/PhoneHome/

[![The live demo playing through a theft (sped up)](docs/screenshots/live-demo.gif)](https://dhairyaaprajapati.github.io/PhoneHome/)

Press *Start the theft* and it plays the whole story in about 30 seconds. The thief gets two PINs wrong, unlocks the phone with yours, gets stopped by Bank Guard at the banking app, and then the bank cuts the phone off. The signing key, the signatures and the bank's checks are real (WebCrypto, RS256). The phone, the bank and the network in between are simulated.

Two things to try once it's finished:

- Untick *The bank listens to theft signals* and run it again. Without the signal, the thief resets the password by text and empties the account.
- Press *Try to forge a signal*. The bank rejects a token signed with the wrong key, an edited token and an unsigned one, and it only acts once on a replay.

The demo is one HTML file, [docs/index.html](docs/index.html), with no libraries and no requests to other sites.

## What it does

On the phone (Kotlin, no third-party libraries):

- Reports location, battery, network and SIM every 15 minutes, or every 30 seconds in Lost Mode
- Sends its last location as it's switched off, and checks in after a reboot before anyone unlocks it (Direct Boot)
- Alerts on wrong PINs, and separately on any unlock while it's in Lost Mode
- Bank Guard: fingerprint or face only for the apps you pick, then the owner pattern. Three wrong patterns and the phone locks, and it can take a front-camera photo
- App Shield: in Lost Mode, opening a protected app or Settings locks the phone straight away
- If someone adds their own fingerprint (all it takes is the PIN), the key behind Bank Guard is destroyed and you get an alert

On the laptop (Python server and web dashboard):

- Live map with the phone's trail
- Locate, ring, lock, show a message, and Lost Mode with an optional siren
- Alerts in the browser and on another phone through ntfy
- A security check of the phone: screen lock, patch level, USB debugging, where its key is stored
- Two-factor sign-in and an audit log
- Theft signals to linked services, plus direct actions for Starling (freeze cards), Keycloak and Microsoft Entra ID (sign out everywhere)

![Dashboard in Lost Mode](docs/screenshots/dashboard-lost.png)

## Running it yourself

You need Python 3.10 or newer.

### Theft signals demo in one command

This runs the real thing on your machine: the PhoneHome server, Demo Bank as a second server, and the phone simulator playing the theft.

```bash
pip install -r server/requirements.txt
python demo/theft_signals_demo.py --open
```

On Windows you can just double-click `demo\Start-PhoneHome-Demo.bat`. The first run installs the packages, then it opens both pages in your browser and waits for you to press Enter.

### Server

```bash
cd server
python -m venv .venv
# Windows: .venv\Scripts\activate    macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
python -m phonehome_server --lan
```

Open http://localhost:8000, paste the one-time setup token from the terminal (it's also saved to `server/data/SETUP_TOKEN.txt`) and create your account. `--lan` lets a phone on the same Wi-Fi connect.

### Without a phone

In a second terminal, with the same venv active, from the repo root:

```bash
python simulator/fake_phone.py --server http://localhost:8000 pair 123456   # code from "Pair a phone"
python simulator/fake_phone.py theft   # scripted theft: knows the PIN, fails Bank Guard, Lost Mode, SIM swap, power off
python simulator/fake_phone.py run     # or behave like a normal phone and answer commands
```

### Android app (Android 10 or newer)

Open the `android` folder in Android Studio and run it on your phone, or grab the debug APK from the latest CI run (the `PhoneHome-debug-apk` artifact under Actions).

In the app, enter the server address and the pairing code, then go through the permission list. Location needs "Allow all the time". If Android says *Restricted setting*, open App info, tap the three-dot menu and allow restricted settings. Then start protection, set an owner pattern, and pick your banking apps under Bank Guard.

### Reaching the server from outside your Wi-Fi

For a quick demo, `cloudflared tunnel --url http://localhost:8000` gives you a temporary HTTPS address (pair again if it changes). For something permanent, run `docker compose up -d` on a Raspberry Pi or a small VM and put a Cloudflare Tunnel or Tailscale Funnel in front of it. Release builds of the app only talk HTTPS.

For alerts on your phone, install the ntfy app, then in the dashboard open Settings, fill in a private random topic, save, and send a test alert.

## How it works

```mermaid
flowchart LR
    subgraph phone["Android phone"]
        key["Keystore key<br/>(StrongBox / TEE)"]
        svc["Protection service"]
        admin["Device admin<br/>lock + wrong PIN"]
        shield["Bank Guard<br/>biometric + owner pattern"]
    end
    subgraph server["Your server: Python, FastAPI, SQLite"]
        api["Device API"]
        mon["Monitor<br/>offline, SIM, rules"]
        dash["Dashboard"]
    end
    svc -- "signed requests, long-poll" --> api
    api -- "server-signed replies" --> svc
    browser["Laptop browser"] -- "password + 2FA" --> dash
    mon -- "push alert" --> ntfy["ntfy app<br/>on your other phone"]
    mon -- "CAEP events over SSF<br/>(signed SETs)" --> bank["Your bank and other<br/>linked services"]
    mon -- "direct API calls" --> apis["Starling, Keycloak,<br/>Microsoft Entra ID"]
```

Some of the security decisions (the full threat model is in [docs/SECURITY.md](docs/SECURITY.md)):

- No shared secrets. Each phone generates an ECDSA P-256 key in the Android Keystore (the Titan M2 chip on a Pixel) and it can't be exported. The server only stores public keys.
- Everything is signed in both directions. Requests carry a timestamp and a nonce so they can't be replayed, and replies are signed with a server key the phone pins at pairing, so a forged "turn off Lost Mode" is ignored even if TLS is broken.
- Bank Guard only accepts strong biometrics, and the match has to unlock a Keystore key that Android invalidates when a new fingerprint is enrolled. If the check can't be shown, it fails closed and locks the phone.
- Least privilege. Device admin only asks for lock and wrong-PIN monitoring, not wipe. Bank Guard uses Usage Access rather than an Accessibility Service, which is the permission banking malware abuses. The intruder photo is opt-in.
- The dashboard has Argon2id passwords, TOTP, rate limiting, a one-time setup token, SameSite=Strict cookies with a CSRF token, a strict CSP and an audit log.
- It's self-hosted, so the location history stays with you, and it expires automatically.

## Theft signals

| Level | Raised by | What linked services do |
|---|---|---|
| Missing (medium) | Lost Mode, a SIM swap, a new fingerprint | Extra checks, text-message resets paused |
| Stolen (high) | A failed Bank Guard check, an unlock during Lost Mode, or Report stolen | End every session, stop trusting texts to the phone, freeze cards, pause sign-in |
| Recovered (low) | Only you, with "I've got it back" | Sign-in and text codes work again. Frozen cards stay frozen until you unfreeze them |

The server is an SSF 1.0 transmitter: discovery metadata, an OAuth client-credentials token endpoint, stream management and verification. Events are CAEP Security Event Tokens signed with RS256, delivered by push (RFC 8935) or poll (RFC 8936). Demo Bank in `demobank/` is a separate receiver I wrote from the specs rather than from the server code, so it also works as an interop check. It rejects tampered, replayed or misaddressed tokens with the RFC 8935 error codes.

As far as I could find, Shared Signals is only used between companies today, and no consumer anti-theft tool sends them. The design, the research behind it and the threat model are in [docs/THEFT-SIGNALS.md](docs/THEFT-SIGNALS.md).

![Theft report on the dashboard, with how long each signal took](docs/screenshots/signals-panel.png)

## Repo layout

```
server/      FastAPI + SQLite server, the dashboard (plain JS + Leaflet), the Shared Signals transmitter
android/     Kotlin app, minSdk 29, targetSdk 35
simulator/   a fake phone that speaks the same protocol
demobank/    a pretend bank that receives theft signals
demo/        the one-command theft signals demo, and a Windows .bat for it
docs/        threat model, protocol, theft signals write-up, demo guide, and the browser demo
```

## Tests

```bash
cd server
pip install -r requirements-dev.txt
pytest                                        # 77 tests, including the simulator end to end
bandit -c pyproject.toml -r phonehome_server
pip-audit -r requirements.txt
cd ../demobank && pytest                      # 17 tests, including both servers end to end
```

CI runs all of this on every push and builds the debug APK.

## Status and limitations

The server, dashboard, simulator and Demo Bank are tested and working. I haven't tested the Android app on a real phone yet, so treat that part as a work in progress.

Things it can't do:

- Track a phone that's switched off. Nothing can run then. It sends a last location at shutdown and checks in again at boot.
- Survive a factory reset. Android's Factory Reset Protection still makes the phone useless to a thief, though.
- Run on iPhone. iOS doesn't let apps run in the background like this, lock the device or see which app is open. Use Find My and Stolen Device Protection there.
- Make every bank listen. A service has to run a Shared Signals receiver, or have an adapter. That's why it's built on an open standard.
- Hide the first glimpse. Bank Guard covers a protected app within about half a second, so a thief might see the first screen for a moment.

Use it alongside Android's own theft protection and Find My Device, not instead of them.

## Licence

MIT. Map data © OpenStreetMap contributors, tiles © CARTO. Leaflet is BSD-2-Clause, and the B612 font is under the SIL Open Font Licence.
