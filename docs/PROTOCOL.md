# Phone and server protocol (PH1)

JSON over HTTPS. Every request from the phone is signed with its Keystore key, and every reply is signed with the server key the phone pinned at pairing. The Android app (`Api.kt`) and the simulator (`simulator/fake_phone.py`) are two independent implementations of this page, and the test suite runs the simulator against the server.

## Request signature

Headers on every phone request:

| Header | Value |
|---|---|
| `X-PH-Device` | device id (24 hex characters), or `new` when pairing |
| `X-PH-Timestamp` | Unix time in seconds. Must be within 300 s of the server's clock |
| `X-PH-Nonce` | 32 random hex characters. Never reused |
| `X-PH-Signature` | base64 DER ECDSA-P256-SHA256 signature over the canonical string below |

Canonical string: the fields joined with `\n`, no trailing newline.

```
PH1-REQ
POST
/api/device/checkin
<device id or "new">
<timestamp>
<nonce>
<lowercase hex SHA-256 of the exact request body bytes>
```

The server checks, in order: size limit, header format, clock skew, rate limit, that the device exists and isn't removed, and the signature. Only then does it record the nonce (a reused nonce is a replay) and parse the body.

## Response signature

Every `200` reply from the device API carries `X-PH-Signature`. It's an ECDSA signature by the server key over:

```
PH1-RES
<device id>
<the nonce from the request>
<lowercase hex SHA-256 of the exact response body bytes>
```

The phone verifies it against the pinned key before acting on anything in the reply. Error responses are never signed, so the phone only logs them and retries later. A network attacker therefore can't make the phone unpair, end Lost Mode, or run a command.

## Endpoints

### `POST /api/device/pair`

Signed with the key being enrolled (`X-PH-Device: new`), which proves the phone holds it.

```json
{"code": "482913", "public_key": "<base64 SubjectPublicKeyInfo, EC P-256>", "name": "Pixel 10 Pro",
 "model": "Google Pixel 10 Pro", "os_version": "Android 16", "app_version": "1.0.0", "key_level": "strongbox"}
```

Reply (signed using the new device id):

```json
{"device_id": "9f2c…", "server_public_key": "<base64 SPKI>", "server_fingerprint": "3E7A 1CB1 …",
 "device_fingerprint": "…", "config": { … }}
```

### `POST /api/device/checkin`

Heartbeat. Everything is optional.

```json
{
  "status": {"battery": {"level": 81, "charging": false}, "network": {"type": "wifi"},
             "sim": {"state": "ready", "operator": "23410", "operator_name": "O2 - UK"},
             "screen": {"interactive": false, "locked": true},
             "posture": {"screen_lock": true, "encrypted": true, "patch": "2026-11-05", "adb": false,
                         "key_level": "strongbox", "bg_location": true, "admin": true,
                         "biometric_key": "ready", "biometrics_enrolled": true}},
  "location": {"lat": 51.5307, "lon": -0.1239, "accuracy": 9.5, "provider": "gps", "time": 1766075000000},
  "location_source": "heartbeat",
  "events": [{"id": "uuid", "type": "failed_unlock", "ts": 1766075000, "data": {"attempts": 2}, "location": {…}}],
  "results": [{"id": 12, "status": "done", "detail": "Rang for 30 s"}]
}
```

Events are idempotent by `id`. Re-sending one, for example after a lost reply, is harmless.

| Event | Sent when |
|---|---|
| `boot` | the phone started (`data.locked`: before the first unlock) |
| `shutdown` | the phone is powering off (sent in its last seconds) |
| `airplane_mode` | airplane mode was switched on |
| `failed_unlock` | a wrong screen-lock PIN (`data.attempts`) |
| `unlock_success` | an unlock during Lost Mode only |
| `shield_block` | App Shield locked the phone (`data.app`, `data.package`) |
| `admin_disable_requested`, `admin_disabled` | someone tried to remove, or removed, device admin |
| `guard_failed` | the owner check failed: biometrics, then 3 wrong patterns (`data.app`, `data.package`, `data.context` = `app` or `phonehome`, `data.photo`) |
| `biometrics_changed` | the biometric-bound Keystore key was invalidated: a fingerprint or face was added or removed, or the screen lock was turned off (`data.source` = `background`, `guard`, `phonehome` or `app`). Sent once per change |
| `biometrics_trusted` | the owner confirmed the current fingerprints and faces in the app, after the owner pattern (`data.after_change`) |
| `guard_unavailable` | Bank Guard couldn't show its check, so it locked the phone instead |
| `owner_secret_failed`, `protection_stopped`, `lost_mode_cleared` | actions in the app guarded by the owner check |

### `POST /api/device/photo/<event id>`

The intruder photo for a `guard_failed` event. The body is the raw JPEG (`Content-Type: image/jpeg`, 1.5 MB at most), signed exactly like any other request. Because the event id is part of the signed path, a photo can't be re-attached to a different event. The server checks the JPEG signature bytes, stores the file under a name it chooses itself, and attaches it to the alert for that event, whichever of the two arrives first. Reply: `{"ok": true, "photo_id": 7}` (signed).

### `POST /api/device/poll`

`{"wait": 50}`. This is a long-poll: the server holds the request open until a command arrives, the mode changes, or `wait` seconds pass. The result is near-instant remote control without Google push services.

### Every reply

```json
{
  "config": {"mode": "normal", "heartbeat_seconds": 900, "poll_wait_seconds": 50,
             "lost": {"message": "…", "contact": "+44 …", "siren": false}, "server_time": 1766075000},
  "commands": [{"id": 12, "type": "ring", "params": {"seconds": 30}}]
}
```

Commands: `locate`, `ring` (`seconds`), `stop_ring`, `lock`, `message` (`text`, `contact`). Delivery is at-least-once: a delivered command that has no result after 90 s is offered again, and the phone skips ids it has already run. In Lost Mode the config changes to `heartbeat_seconds: 30` and `poll_wait_seconds: 25`.

## Theft Signal Network (for linked services)

Separate from the phone protocol: this is the standard OpenID Shared Signals Framework 1.0 interface that banks and other services use to hear about thefts. The design and the reasoning are in [THEFT-SIGNALS.md](THEFT-SIGNALS.md).

| Endpoint | Purpose |
|---|---|
| `GET /.well-known/ssf-configuration` | Transmitter metadata (`spec_version` `1_0`, `jwks_uri`, endpoints, both delivery methods) |
| `GET /.well-known/oauth-authorization-server` | RFC 8414 metadata: the token endpoint |
| `GET /ssf/jwks.json` | The RS256 key that signs every SET |
| `POST /ssf/token` | OAuth 2.0 client credentials. Scopes `ssf.manage`, `ssf.read`. Tokens last 30 min |
| `POST, GET, PATCH, PUT, DELETE /ssf/stream` | Stream management, one stream per linked service |
| `GET, POST /ssf/status` | Read or set `enabled`, `paused` or `disabled` |
| `POST /ssf/verify` | Ask for a verification event (at most once per 15 s) |
| `POST /ssf/poll/{stream_id}` | Poll delivery (RFC 8936) with `ack`, `setErrs` and long-polling |

A theft sends four SETs per service, in this order, sharing one `txn`:

```json
{"iss": "https://phonehome.example.com", "jti": "…", "iat": 1766075000, "aud": "phc_…", "txn": "…",
 "sub_id": {"format": "email", "email": "you@example.com"},
 "events": {"https://schemas.openid.net/secevent/caep/event-type/session-revoked": {
   "event_timestamp": 1766075000, "initiating_entity": "policy",
   "reason_admin": {"en": "PhoneHome: Failed the Bank Guard owner check (Barclays) on 'Pixel 10 Pro'"},
   "reason_user": {"en": "Your phone was reported stolen, so you were signed out to keep your account safe."}}}}
```

The other three are `credential-change` (`credential_type` `phone-sms`, `change_type` `revoke`), `device-compliance-change` (to `not-compliant`) and `risk-level-change` (`principal` `USER`, to `HIGH`). A missing phone sends only `risk-level-change` to `MEDIUM`. Recovery sends `risk-level-change` to `LOW` and `device-compliance-change` back to `compliant`.

## Signing in Python

```python
import base64, hashlib, secrets, time
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

def sign_request(key: ec.EllipticCurvePrivateKey, path: str, device_id: str, body: bytes) -> dict:
    ts, nonce = str(int(time.time())), secrets.token_hex(16)
    canonical = "\n".join(["PH1-REQ", "POST", path, device_id, ts, nonce, hashlib.sha256(body).hexdigest()])
    signature = key.sign(canonical.encode(), ec.ECDSA(hashes.SHA256()))
    return {"X-PH-Device": device_id, "X-PH-Timestamp": ts, "X-PH-Nonce": nonce,
            "X-PH-Signature": base64.b64encode(signature).decode()}
```
