# Security design and threat model

PhoneHome is a security tool, so its own design has to hold up when someone is actively working against it. This page covers what it protects, who it defends against, how each threat is handled (with pointers to the code), and what it deliberately does not do.

## What it protects

| Asset | Why it matters |
|---|---|
| Control of the phone (lock, ring, Lost Mode, messages) | A forged "turn off Lost Mode" or a hijacked dashboard would undo the whole point |
| The phone's location and status | Personal data. It should only ever reach the owner |
| The owner's accounts on a stolen phone | The real loss in a phone theft is often the bank account, not the handset |
| The dashboard account | It can track and lock the phone, so it is the highest-value target |

## Who it defends against

1. **Opportunistic thief** who doesn't know the PIN. By far the most common case.
2. **Thief who knows the PIN.** This is a widely reported pattern: watch someone type their passcode in a bar or on a train, then take the phone and go straight for banking and email apps.
3. **Network attacker** on public Wi-Fi or a malicious proxy, trying to read or forge traffic.
4. **Internet attacker** going after the dashboard: password guessing, CSRF, XSS.
5. **Server compromise**, from a leaked database file up to full takeover.

Out of scope: attackers who can extract keys from secure hardware, malware with root on the phone, and state-level adversaries.

## Trust boundaries

```mermaid
flowchart LR
    subgraph phone["Phone (attacker may hold it)"]
        key["Keystore key<br/>StrongBox / TEE"]
        app["PhoneHome app"]
    end
    net(["Internet / Wi-Fi<br/>(untrusted)"])
    subgraph server["Your server"]
        api["Device API"]
        dash["Dashboard API"]
        db[("SQLite: public keys,<br/>hashed sessions")]
    end
    browser["Owner's browser"]
    app -- "every request signed by the phone" --> net --> api
    api -- "every reply signed by the server" --> net --> app
    browser -- "password + 2FA, CSRF token" --> dash
```

## Threats and controls

| Threat | Control | Code |
|---|---|---|
| Someone impersonates the phone | Each phone generates an ECDSA P-256 key inside the Android Keystore (StrongBox on a Pixel, otherwise the TEE). It can't be exported, so the phone's identity can't be copied off the device. The server stores only the public key. Pairing requires proof of possession: the enrolment request must be signed by the key being enrolled | `DeviceKey.kt`, `routes_device.py:pair` |
| Recorded requests are replayed | Every request carries a timestamp (±5 min) and a 128-bit nonce that the server remembers. Nonces are stored only after the signature checks out, so junk traffic can't fill the table | `security.py`, `routes_device.py:authenticate` |
| Forged commands or a fake "Lost Mode off" | Requests are signed over method, path, timestamp, nonce and body hash. Every reply is signed by the server's key, which the phone pins at pairing, and the signature is bound to that request's nonce, so old replies can't be replayed either. Unsigned or wrongly signed replies are ignored. This holds even if TLS is broken (for example by a rogue CA) | `Api.kt:verify`, `routes_device.py:signed_json` |
| Traffic is read in transit | Release builds are HTTPS-only and trust only system certificate authorities, not user-installed ones. Debug builds allow plain HTTP on your own Wi-Fi for testing. Signatures still protect integrity there, but not confidentiality | `res/xml/network_security_config.xml` |
| Thief switches protection off | Anything that weakens PhoneHome goes through the owner check first: stopping protection, unpairing, ending Lost Mode, turning off Bank Guard, removing a protected app, or turning off intruder photos. The owner pattern is stored as PBKDF2-SHA256 (120,000 iterations) with exponential lockout, and a failed check raises a critical alert. Device admin stops the app being uninstalled, and an attempt to remove admin rights locks the screen and alerts you | `OwnerSecret.kt`, `MainActivity.kt`, `AdminReceiver.kt` |
| The owner check can't be shown | Bank Guard fails closed: if "Display over other apps" was revoked, or the check screen can't start, the phone locks instead of letting the app open unchecked, and you're alerted | `AppGuard.kt:check` |
| Intruder photos leak | Off unless you turn it on. Taken only while PhoneHome's own check screen is visible, with Android's camera indicator showing. Uploaded as a signed request whose signed path binds it to its event. Served only to the signed-in owner with `no-store`, never sent to ntfy, and deleted with the location history | `IntruderCamera.kt`, `routes_device.py:photo`, `routes_owner.py:get_photo` |
| Thief knows the screen-lock PIN | Bank Guard: before a protected app (bank, email, password manager) can be used, the owner check asks for a strong biometric, with no device-PIN fallback, then the owner pattern, a second secret. Three wrong patterns lock the phone, raise a critical alert with the location, optionally take a front-camera photo, and switch on Lost Mode (on by default). Settings and app stores are guarded too, so Bank Guard can't be switched off on the spot. The biometric match must unlock a Keystore key that Android destroys when a fingerprint or face is added, so a thief who enrols their own finger with your PIN can't pass, and the destroyed key raises a critical *Fingerprint or face added* alert. In Lost Mode, App Shield locks the phone the instant a protected app opens. Alerts also cover wrong PINs and any unlock during Lost Mode | `AppGuard.kt`, `VerifyActivity.kt`, `BiometricKey.kt`, `services.py:handle_event` |
| Thief powers the phone off | Last-gasp report: the shutdown broadcast gives the app a few seconds, which it uses to send the last location. On reboot it reports in before the first unlock (Direct Boot). In Lost Mode the server alerts after 3 minutes of silence | `GuardService.kt:lastGasp`, `BootReceiver`, `services.py:monitor_once` |
| SIM swap | SIM removal and carrier changes raise alerts. Only the carrier code is read, never the SIM serial number | `DeviceState.kt:sim`, `services.py:apply_status` |
| Dashboard password guessing | Argon2id hashing. The same error message for a wrong username or password, with a dummy hash so timing doesn't reveal the username. Rate limits per IP (5 per 15 min) and overall. Optional TOTP second factor, with codes refused if reused | `security.py`, `routes_owner.py:login` |
| Someone else claims a fresh install | The first-run setup needs a one-time token printed on the server console, the same approach Jenkins uses | `context.py:issue_setup_token` |
| CSRF, XSS, clickjacking | HttpOnly SameSite=Strict session cookie, plus a per-session CSRF token on every change. A strict Content Security Policy: no inline scripts and only our own scripts. Data from the phone is inserted with `textContent`, never `innerHTML`. `frame-ancestors 'none'` | `main.py:SecurityHeaders`, `static/app.js` |
| Pairing code brute force | 6 digits, 10-minute expiry, single use, rate-limited per IP. Every open code is cancelled after 10 wrong guesses | `routes_device.py:pair` |
| Resource exhaustion | 64 KB body limit, per-phone rate limit, bounds on every input field | `routes_device.py`, `models.py` |
| Database file leaks | It contains no device secrets (public keys only), session tokens are stored as SHA-256 hashes, and passwords as Argon2id hashes. Location history is deleted after a set number of days (30 by default) | `db.py`, `services.py:monitor_once` |
| Full server takeover | An attacker could see locations and ring, lock or message the phone. They could not wipe it, read its data or install anything: those abilities were never granted. The damage is limited by design | `res/xml/device_admin.xml` |
| Forged or replayed theft signals reach a bank | Security Event Tokens are signed RS256 with a dedicated 2048-bit key published at `jwks_uri` (separate from the phone-protocol key). The reference receiver checks `typ`, `alg` (never `none` or HMAC), `kid`, the signature, `iss`, `aud`, the `iat` window and that there's exactly one event, and keeps a `jti` cache so a redelivered SET is acted on once. All of this is tested with tampered tokens | `ssf.py:SetSigner`, `demobank/receiver.py:_validate` |
| A linked service's credentials are guessed or stolen | 256-bit random client secrets, stored only as SHA-256 and compared in constant time, with a dummy hash for unknown IDs. Failed token requests are rate-limited per IP. Access tokens expire after 30 minutes and are scoped (`ssf.manage`, `ssf.read`). A service can only see its own stream. Unlinking revokes its tokens and drops anything queued | `ssf.py`, `routes_ssf.py:token` |
| A linked service uses push delivery to probe your network (SSRF) | Push endpoints must be https, or plain http to this machine only (`PHONEHOME_SSF_ALLOW_HTTP` is for lab networks). Redirects aren't followed, and only a status code and a short error come back. The receiver's authorization header is stored but never echoed in stream configurations | `ssf.py:check_push_url` |
| Fake theft reports used to lock you out | Raising the risk level needs evidence signed by your phone's Keystore key, or your dashboard login (password plus TOTP). Only you can lower it. What services do is reversible, except frozen cards, which you unfreeze yourself, on purpose | `signals.py` |
| Theft signals leak personal data | Each service knows you by your email there, or by a pairwise ID that's different for every service. SETs carry a short reason and no location. Adapter credentials are write-only and never sent back to the browser | `ssf.py:subject_for`, `adapters.py:view` |

Every action taken from the dashboard and every sign-in attempt is written to an audit log, which is shown in Settings.

## Deliberate decisions

- **No remote wipe.** The device admin policy asks for `force-lock` and `watch-login` only. A wipe button is irreversible. On a self-hosted server it would turn a server compromise into data destruction. Google's Find My Device already offers erase, with Google-account security behind it. Leaving it out is capability minimisation.
- **No PIN fallback in the owner check.** Android's biometric prompt can normally fall back to the device PIN. Here it is restricted to `BIOMETRIC_STRONG`, because the PIN is exactly what a shoulder-surfing thief has. The fallback is a separate secret instead, used only by PhoneHome.
- **Biometrics are bound to a key, not a callback.** A plain `BiometricPrompt` success callback accepts any enrolled fingerprint, including one a thief added with the PIN, and can be faked by hooking the app on a rooted phone. The owner check instead passes a `CryptoObject` for an ECDSA key created with `setUserAuthenticationRequired(true)`, per-use strong-biometric authentication and `setInvalidatedByBiometricEnrollment(true)` (StrongBox where available). Only a successful Keystore signature counts. When a fingerprint or face is added or removed, or the screen lock is turned off, Android permanently invalidates the key: the owner check falls back to the pattern, the service reports `biometrics_changed` (checked on every heartbeat and screen on, off or unlock), and the new biometrics are trusted again only through an explicit action in the app after a warning and the owner pattern. First-time setup is the only moment enrolled biometrics are trusted automatically.
- **Usage Access instead of an Accessibility Service for Bank Guard and App Shield.** Accessibility could also read the screen and tap buttons. That is far more power than "which app is in front?", and it is the permission Android banking malware abuses most. The cost is up to half a second before the check covers the app, which is acceptable.
- **The intruder photo stays within Android's rules.** Android 11 and later block background camera access. The photo is taken only while PhoneHome's check screen is in the foreground, so it uses the camera the way Android intends, indicator included. It is off unless you turn it on.
- **No Google Play Services or Firebase.** The app works on any Android phone, data goes only to your server, and there is no third-party account involved. Instant commands come from HTTP long-polling. The trade-off is some battery, kept down by holding a wake lock only while working, except in Lost Mode.
- **No third-party libraries in the app.** The APK contains this code and the Kotlin standard library only, so there's no supply chain to audit.
- **`allowBackup="false"`**, so app data can't be pulled with `adb backup` or restored onto another phone.
- **Theft signals use open standards, not a private API.** PhoneHome is an OpenID Shared Signals (SSF 1.0) transmitter sending CAEP events, so any service that implements the CAEP interoperability profile can listen to it. Signals can tighten security automatically, but only the owner can lower the risk level again. See [THEFT-SIGNALS.md](THEFT-SIGNALS.md).
- **Privacy by default.** Normal unlocks are never reported (only unlocks during Lost Mode). No phone numbers, contacts or messages are read. Location history expires. Everything stays on your server.

## Known limitations

- **Power off:** no app can run while the phone is off. PhoneHome captures the location at shutdown and reports again at boot. Some recent Pixels can be found by Google's Find My Device network for a while after power-off, using hardware support third-party apps can't access.
- **Factory reset** removes PhoneHome. Android's Factory Reset Protection (tied to your Google account) still makes the phone useless to the thief.
- **Safe mode** disables third-party apps until the next normal reboot. Banking apps are disabled too, and PhoneHome reports in again at the next normal boot.
- **Rooted attackers** can bypass app-level protection. The Keystore key still can't be extracted.
- **Bank Guard's first glimpse:** a protected app is covered within about half a second of opening. The thief can't use it, but might see its first screen. Android 15's Private space is a built-in way to hide apps behind a separate lock, and it works well alongside Bank Guard.
- **Clock:** the phone's clock must be within 5 minutes of the server's. Automatic time keeps it there.
- **ntfy.sh topics are public by name.** Use a long random topic (the dashboard generates one) or a self-hosted ntfy with access control.
- **Single owner:** the dashboard has one account. That fits a personal tool. Multi-user support would need roles.
- **The server keys** are files (`data/server_key.pem` and `data/ssf_signing_key.pem`, mode 0600). Production systems would keep them in a KMS or HSM.
- **Theft signals only help where services listen.** Today that means services with a Shared Signals receiver, or one of the three adapters.

## Use it alongside the platform's own protection

Turn on Android's built-in Theft Protection (Theft Detection Lock, Offline Device Lock, Identity Check) and Google's Find My Device as well. PhoneHome adds self-hosted control, App Shield and a full event trail. It isn't a replacement for those.
