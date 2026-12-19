# Demo guide

How I show PhoneHome to someone, with a real phone or without one.

The quickest option is the browser demo, which needs nothing installed: https://dhairyaaprajapati.github.io/PhoneHome/

## Setup with a real phone

1. Start the server and make it reachable over HTTPS, either with `cloudflared tunnel --url http://localhost:8000` or with Docker on an always-on machine. Pair the phone with that address.
2. Install ntfy on a second phone and subscribe to your topic, so alerts come through during the demo.
3. On the phone, set the owner pattern, add a banking app to Bank Guard, turn Bank Guard on, and turn on *Take a photo when the check fails*.
4. Check the app says *Protection is on* and every required permission says *Done*.

No phone? Run `python simulator/fake_phone.py theft` and the dashboard plays the same story live, with a clearly labelled stand-in photo.

## The main walkthrough (about five minutes)

1. The problem. Someone watches you type your PIN on the train, takes the phone and goes straight into your banking app. Most protection stops at the PIN. This is the layer behind it.
2. Where is it? Show the map, the coordinates and the security check. *Device key in secure hardware* means the signing key is in the phone's security chip (the Titan M2 on a Pixel) and can't leave it.
3. Ring it. Click *Ring for 30 s*. It rings within a second or two without Google's push service, because the phone keeps a long-poll open to your server.
4. Bank Guard. Hand the phone to someone, tell them your screen-lock PIN and ask them to open the banking app. It asks for a fingerprint first, then the owner pattern, never the PIN. After three wrong patterns the phone locks, a *Failed owner check* alert arrives on the laptop and the other phone with their photo, and Lost Mode switches on by itself.
5. Try to switch it off. Unlock it again and open Settings. In Lost Mode, App Shield locks the phone straight away.
6. Power it off. The dashboard shows *Phone is switching off* with the last location, sent in the few seconds Android allows during shutdown.
7. The receipts. Open Settings, then the security log, and walk through the threat model in `docs/SECURITY.md`.

## Theft signals (about two minutes)

Run `python demo/theft_signals_demo.py --pause 3` and put the two pages side by side: the PhoneHome dashboard on the left and Demo Bank on the right. When the script asks, sign in to Demo Bank as the customer (that's the banking app on the phone that's about to be stolen), then press Enter to start the theft.

1. Why it matters. Bank Guard stops a thief opening the banking app, but a thief with the phone and the PIN doesn't need the app. They can reset accounts from their own phone, because the reset codes arrive on yours. The fix is to make every service stop trusting the phone.
2. The standard. Open *Theft signals* on the dashboard. Companies already do this between their own systems with OpenID Shared Signals: Google Workspace, Okta and Keycloak tell each other to revoke sessions. Here the phone owner's own server is the transmitter. Demo Bank linked with a client ID and secret and verified its stream.

   ![Demo Bank linked and verified](screenshots/signals-linked.png)
3. The theft. When the story reaches the failed Bank Guard check, watch Demo Bank. The phone's banking session ends with "You've been signed out", and the fraud desk logs four signed events: sessions revoked, texts to the phone untrusted, card frozen, risk HIGH.
4. The timing. On the dashboard, *Reported stolen* shows each delivery and how long it took, which is tens of milliseconds locally. The thieves in the Met Police case in `docs/THEFT-SIGNALS.md` needed minutes.
5. Recovery. Click *I've got it back*. Demo Bank allows sign-in and text codes again, but the card stays frozen. Signals can tighten security automatically, but loosening it needs a person.

## FAQ

**Why not allow the phone's PIN as a fallback, like other apps do?**
The PIN is exactly what the attacker has in this threat model. The prompt only allows strong biometrics, with no device credential, and the fallback is a separate secret that only exists for PhoneHome.

**Couldn't the thief just add their own fingerprint, since they know the PIN?**
They can add it, but it won't work. The fingerprint has to unlock a key in the phone's security chip, and Android destroys that key as soon as a new fingerprint or face is enrolled. Bank Guard then only accepts the owner pattern, and the laptop gets a *Fingerprint or face added* alert within seconds.

**What if the check can't appear, say the permission was revoked?**
It fails closed. The phone locks instead of letting the app open unchecked, and the dashboard gets an alert. Settings and the app stores sit behind the same check, so it can't just be turned off.

**How do you stop someone faking the phone's messages?**
Each phone has an ECDSA P-256 key generated in the Android Keystore that can't be exported. Every request is signed over the method, path, timestamp, a random nonce and the body hash. The server only keeps public keys, so a database leak can't be used to impersonate a phone.

**And replay attacks?**
Requests older than five minutes are rejected and every nonce is remembered, so a recorded request can't be sent twice. Replies are signed by the server and bound to the request's nonce, so old replies can't be replayed to the phone either.

**Why sign anything if it already uses HTTPS?**
TLS can fail: a mis-issued certificate, a corporate proxy, a debug build on plain HTTP. A forged "turn off Lost Mode" would defeat the whole thing, so commands are authenticated at the message layer as well.

**Isn't taking someone's photo creepy?**
It's off by default, only happens on your own phone after a failed owner check, and only while PhoneHome's own screen is showing, with Android's camera indicator on. The photo only goes to your server and is deleted along with the location history.

**Why no remote wipe?**
On a self-hosted server, a wipe button would turn a server compromise into data loss. The device admin policy only allows locking and wrong-PIN monitoring. Google's Find My Device already does wipe, with your Google account's security behind it.

**Bank Guard watches which app is open. Isn't that what malware does?**
Banking trojans abuse the Accessibility Service, which can read the screen and tap buttons. Bank Guard uses Usage Access, which only says which app is in front.

**What happens if the phone is switched off?**
Nothing can run while it's off. It sends a last report during shutdown, reports again at boot before anyone unlocks it (Direct Boot), and in Lost Mode the server raises an offline alert within three minutes.

**Why would a bank trust a signal from someone's personal server?**
For the same reason companies trust SSF between vendors. The signal is signed with a key published at the transmitter's `jwks_uri`, it only goes to services the owner linked, and it can only remove trust. A forged "this phone is stolen" at worst makes the bank ask you to sign in again, and that asymmetry is what makes it safe to accept.

**What stops someone flooding services with fake thefts?**
Raising the level needs evidence signed by the phone's hardware key, or the owner's dashboard login with two-factor. Only the owner can lower it again. Linked services get their own credentials and can only see their own stream.

**Haven't Google or Apple done this already?**
They protect their own account and settings on the phone (Identity Check, Stolen Device Protection). Neither tells your bank. Shared Signals exists, but only between companies. A 2026 CCS paper on passkey revocation found most people would revoke access after a theft, that doing it site by site doesn't scale, and recommended simple global actions. That's the gap this fills.

**Why four separate events instead of one?**
The CAEP interoperability profile says one event per SET, and each event means something different to a receiver. A shared `txn` lets the receiver see they come from one theft. They're delivered in order, so the session ends first.

**What's next?**
Key attestation, so the server can check the phone's key really is hardware-backed. UnifiedPush for more battery-friendly wake-ups. A Wear OS companion. Signed releases with reproducible builds. Multiple users on one dashboard.
