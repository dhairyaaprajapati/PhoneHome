# Theft Signal Network: continuous access evaluation for ordinary people

The idea: when a phone is stolen, every service you use should stop trusting it within seconds, so knowing your PIN gets the thief nothing.

PhoneHome turns a theft into a standard security event and broadcasts it with the OpenID Shared Signals Framework (SSF 1.0), using CAEP event types. These are the same open standards Google Workspace, Okta, SailPoint and Keycloak use inside companies to tell each other "revoke this person's sessions now". As far as I can find, nobody had made an ordinary person's own anti-theft system the *transmitter*. That is the gap this project fills.

![Demo Bank after the theft signal: the session on the stolen phone is gone, the card is frozen and text-message resets are paused](screenshots/demobank-after.png)

## 1. The problem: a thief with your phone *and* your PIN

Thieves in London often watch the PIN being typed, then snatch the phone. The phone is not the prize. Your accounts are, because the unlocked phone is the key-ring for almost all of them:

- Banking and payment apps that accept the device PIN, or a reused app PIN.
- Email and text messages on the phone, which is where every other service sends its password-reset links and one-time codes. With them, a thief can take over your accounts *from their own device*, without ever opening your banking app.
- Saved passwords and passkeys, which on most phones are released with the screen-lock PIN.

The Metropolitan Police describe exactly this. In one case a gang snatched a phone outside a Soho bar, changed the passcode within minutes and took out a loan "in a matter of seconds". The victim lost £22,000 to fraudulent loans, plus money from his bank accounts, his crypto wallet and Apple Pay. The same gang was linked to up to 60 thefts and £225,000 [1].

## 2. What already exists, and what doesn't

| Defence | What it does | What it leaves open |
|---|---|---|
| Google Identity Check, extended to banking apps in January 2026 [2] | Outside your trusted places, apps that use Android's biometric prompt need a fingerprint or face, even if the PIN is known | Doesn't apply inside trusted places. Only covers apps that use the biometric prompt, and is documented only for Pixel and Samsung. Does nothing about reset links and codes arriving in email and text messages on the phone |
| Apple Stolen Device Protection | Biometrics and a delay for sensitive Apple account changes away from familiar places | Protects Apple's own account and settings, not your other services |
| Android 17 theft features [3] | Snatch detection on by default, stronger remote lock, one-time-password hiding from other apps | All on the phone. No other service hears about the theft |
| PhoneHome Bank Guard | Biometric-only owner check before protected apps, with an owner pattern as the fallback, and a key that dies if a thief adds a fingerprint | Also on the phone. The thief can still use your email and texts to reset accounts elsewhere |
| Enterprise SSF and CAEP (Google Workspace [4], Keycloak [5], Microsoft Continuous Access Evaluation [6]) | Identity providers, MDM and security tools tell apps to revoke sessions in near real time | Only inside companies. An MDM, identity provider or security tool is the transmitter. The FIDO Alliance white paper mentions lost devices only for corporate device recovery, and never names the device or the person as the sender [7] |
| Research: passkey revocation (ACM CCS 2026) [8] | Studied the "thief knows your PIN" case. 82–95% of people said they would very likely revoke access after a theft. They found deleting access site by site cumbersome and unscalable, and none of today's options came out clearly best. The authors recommend simple global actions | Proposes no mechanism. Notes that a thief can dodge deletion by switching off the phone's network, so revocation has to happen on the services' side |
| Research: two-party signing for passkeys (ASIACCS) [9] | A helper co-signs each passkey use, so a compromised device can't sign alone | A different approach, on the credential itself. Every site still needs a new passkey |

**The gap:** a person has no way to make one theft report reach all their services at once, in a standard they could adopt. This project fills it with an open-standard transmitter that the victim owns and that is triggered by evidence from the phone. Every service can listen to it without trusting any vendor.

I can't promise nobody has built something similar privately. I found no product, paper or open-source project that does it.

## 3. The design

```mermaid
sequenceDiagram
    autonumber
    participant T as Thief (knows the PIN)
    participant P as Phone (PhoneHome app)
    participant S as Your PhoneHome server
    participant B as Bank (SSF receiver)
    participant A as Services without SSF<br/>(Starling, Keycloak, Microsoft)
    T->>P: Opens the banking app
    P->>P: Bank Guard: no fingerprint match, 3 wrong owner patterns
    P->>S: guard_failed (signed request)
    S->>S: Risk level LOW to HIGH: open an incident (txn)
    par Shared Signals push (RFC 8935)
        S->>B: session-revoked SET (RS256)
        S->>B: credential-change (phone-sms revoked)
        S->>B: device-compliance-change (not-compliant)
        S->>B: risk-level-change (HIGH)
    and Direct actions
        S->>A: Freeze cards, sign out everywhere
    end
    B-->>S: 202 Accepted (x4)
    B->>B: End sessions, freeze the card, pause text-message resets, pause sign-in
    S->>S: Contained: measures the time
```

### A graduated response

Like incident severities, the risk level only goes up automatically. Only you bring it back down.

| Level | Raised by | What services receive |
|---|---|---|
| Medium: missing or suspicious | Lost Mode switched on, a SIM swap or removal, a new fingerprint or face, wrong-PIN limit reached, an attempt to remove device admin | `risk-level-change` to `MEDIUM`. Services can ask for extra checks on new payees and pause text-message resets |
| High: stolen | A failed Bank Guard check, an unlock during Lost Mode, a protected app opened in Lost Mode, a SIM swap or new fingerprint *during* Lost Mode, or Report stolen on the dashboard | `session-revoked`, `credential-change` (`phone-sms`, `revoke`): stop trusting texts to this phone, `device-compliance-change` to `not-compliant`, and `risk-level-change` to `HIGH`. Adapters run too |
| Low: recovered | Only the owner, with I've got it back | `risk-level-change` to `LOW`, and `device-compliance-change` back to `compliant` |

Two design choices worth defending:

- **Signals may tighten security automatically, but loosening it needs a person.** After recovery, sign-in and text-message codes come back, but a frozen card stays frozen until you unfreeze it in your bank's app.
- **Owners can require confirmation.** With *automatic stolen* switched off, strong evidence only raises the level to medium until you press Report stolen. False positives then cost an extra check, not a lockout.

### Speaking the standards exactly

- **Discovery:** `/.well-known/ssf-configuration` (SSF 1.0 §7) with `spec_version: "1_0"`, `jwks_uri`, both delivery methods, configuration, status and verification endpoints, and `authorization_schemes: [{"spec_urn": "urn:ietf:rfc:6749"}]`. Also RFC 8414 metadata for the token endpoint.
- **Authorisation:** OAuth 2.0 client-credentials grant, client secret by HTTP Basic or form post. Tokens last 30 minutes, with scopes `ssf.manage` and `ssf.read` (CAEP interop profile 2.7). Bearer tokens are accepted only in the header. Errors follow RFC 6750 (`WWW-Authenticate: Bearer error="invalid_token"` or `"insufficient_scope"`).
- **Streams:** create, read, update (PATCH), replace (PUT), delete, read and update status (`enabled`, `paused`, `disabled`), and verification (SSF §8). One stream per linked service; a second create gets `409`. Push endpoints must be https; plain http is allowed only for a receiver on the same machine.
- **Security Event Tokens (RFC 8417):**
  - signed RS256 with a 2048-bit key, as the interop profile requires; separate from the phone-protocol key, with an RFC 7638 thumbprint as the `kid`;
  - `typ: secevent+jwt`;
  - `sub_id` at the top level, with no `sub` and no `exp`;
  - **one event per SET**;
  - one `txn` per theft, so a receiver can tie the four events together.
- **Subjects:** your email at that service, or a pairwise `iss_sub` that is different for every service, so services can't use PhoneHome to correlate you. SETs carry no location and no phone data beyond a short reason.
- **Push delivery (RFC 8935):**
  - SETs for one service go in order. If one fails, the rest wait behind it.
  - Retries back off over 2 s, 10 s, 30 s, 2 min, 10 min, 30 min, 1 h and 2 h.
  - A `400` with an RFC 8935 error code (such as `invalid_audience`) fails at once, because retrying can't fix it.
  - Each service is delivered to in parallel with the others.
- **Poll delivery (RFC 8936):**
  - long-polling for up to 25 s;
  - `ack` and `setErrs` are both handled;
  - a SET that wasn't acknowledged is offered again after 60 s.
- **Paused** streams hold their SETs and release them on resume. Disabled streams drop them, and the receiver gets a `stream-updated` event first.

### Services that can't listen yet: adapters

Most banks can't receive CAEP today, so a confirmed theft also runs direct actions with credentials you configure. They are stored server-side and never sent back to the browser:

- **Starling Bank:** freeze every card through the public API (`PUT /api/v2/cards/{cardUid}/controls/enabled`).
- **Keycloak:** sign the user out of every session through the admin REST API. Keycloak's own experimental SSF transmitter then sends `session-revoked` to its apps, so the signal travels on.
- **Microsoft Entra ID:** revoke every sign-in session with Graph `revokeSignInSessions`.

Each adapter has a dry-run Test connection. It validates values that come back from the remote API before using them in a URL; a hostile card ID like `../../accounts` is skipped (this is tested). Network errors are retried, and access-denied errors fail at once.

### Detection on the phone

- **Bank Guard failures**, with an optional front-camera photo.
- **A new fingerprint or face:** the biometric-bound Keystore key is created with `setInvalidatedByBiometricEnrollment(true)`. Android destroys it the moment anyone enrols a finger, which needs only the PIN. The service checks the key on every heartbeat and every time the screen turns on, turns off or is unlocked.
- **SIM swaps and removal**, unlocks during Lost Mode, protected apps opened in Lost Mode, and attempts to remove device admin.
- **Signals come from the server, not the phone.** A thief who switches the phone's network off can't stop a theft you report from your laptop.

## 4. Threat model of the signal network itself

| Threat | Control |
|---|---|
| Forged theft signals sent to a bank | SETs are RS256-signed and the key comes from `jwks_uri`. Demo Bank (an independent implementation) checks `typ`, `alg` (no `none`, no HMAC with a public key), `kid`, signature, `iss`, `aud`, `iat` window and one event per SET. All of these are tested with tampered tokens |
| Replayed SETs | `jti` cache on the receiver: a redelivered SET is accepted again but acted on once (tested). `iat` older than 24 h is refused |
| A service guesses or steals another service's credentials | 256-bit random client secrets, stored only as SHA-256. Constant-time comparison with a dummy hash for unknown IDs. 20 failures per 10 min per IP, then `429`. Short-lived tokens. Unlinking revokes tokens and drops queued SETs. Services can only see their own stream (tested) |
| A malicious receiver uses PhoneHome to probe your network (SSRF) | Push URLs must be https, or http to this machine only. No redirects are followed. Only status codes and a short error string come back to the dashboard |
| Fake theft reports to lock you out (denial of service) | Raising the level needs either evidence signed by your phone's Keystore key, or your dashboard login (password plus TOTP). Only you can lower it. Effects at services are reversible, apart from frozen cards, which you unfreeze yourself |
| Signals leak personal data | Pairwise subjects. No location in SETs. Signals go only to services you linked |
| A thief cuts the phone off before it reports | You can report the theft from the dashboard. Lost Mode raises an alert after 3 minutes of silence |
| The server is taken over | The attacker could send theft signals, which only *remove* trust and are recoverable. They can't read your bank accounts: no service gives the transmitter any data |

## 5. Evaluation

- **Tests:**
  - Server: 77 tests. 25 of them cover the transmitter (metadata, OAuth, streams, push, poll, levels, retries, ordering, pause, disable), 5 cover the adapters and 3 the new fingerprint alert.
  - Demo Bank: 16 receiver tests, including 9 kinds of tampered SET.
  - 1 end-to-end test that starts both servers as separate processes and plays the theft with the phone simulator.
- **Time to contain**, measured on a laptop over loopback:
  - From PhoneHome raising the level to Demo Bank accepting all four SETs: 28–46 ms across runs.
  - The first SET, which ends the bank session, arrives first because SETs for one service go in order.
  - The thieves in the Met case needed minutes.
  - Over the internet, expect network latency on top: still well under a second.
- **Interoperability:**
  - Demo Bank was written from the specifications, not from the server code, and works against the transmitter.
  - Next step: run the OpenID Foundation's SSF 1.0 transmitter conformance suite (CAEP Interop profile, alpha) [10]. It needs the server on a public https address; see *Try it* below.

![The dashboard's theft report: every signal and direct action, with its timing](screenshots/signals-incident.png)

## 6. Limitations and next steps

- **Banks must listen.** The value grows with each service that implements a CAEP receiver. The adapters cover a few services today. That is why it is built on an open standard rather than a private API.
- **Interop profile subjects.** The CAEP interop profile carries user-level subjects (`email`, `iss_sub`), so receivers revoke *all* of a user's sessions rather than just the stolen phone's. For a theft, that is the right default. Device-level revocation with `complex` subjects (user plus device) is a natural extension.
- **A consumer theft profile.** This project shows the pieces exist. The next step is proposing a short "consumer device theft" profile to the OpenID Shared Signals working group: which events to send, in which order, and how to restore trust.
- **Bigger transmitters.** Apple and Google already know when a phone is reported lost. If Find My or Find Hub emitted these same events, every bank could react without any new app.
- **The Android app isn't compiled here.** Build it in GitHub Actions or Android Studio. The server, receiver and protocol are tested end to end.

## 7. Try it

```bash
pip install -r server/requirements.txt
python demo/theft_signals_demo.py
```

The script starts PhoneHome and Demo Bank, links them over Shared Signals and verifies the stream. It then signs the customer in and plays the theft. Open the two printed addresses side by side. The dashboard's Theft signals panel shows the linked services, the theft report and each delivery's timing.

To run the official conformance tests:

1. Put PhoneHome on a public https address, for example with `cloudflared tunnel --url http://localhost:8000`.
2. Set `PHONEHOME_PUBLIC_URL` to that address.
3. Link a service called "OpenID conformance" in Theft signals.
4. Create an SSF transmitter test plan at certification.openid.net, using the client ID and secret.

## References

1. Metropolitan Police, *Met urges Londoners to protect their phones from financial fraudsters*. https://news.met.police.uk/news/met-urges-londoners-to-protect-their-phones-from-financial-fraudsters-497718
2. Gadget Hacks, *Android Identity Check anti-theft feature expands to banking apps*. https://android.gadgethacks.com/news/android-identity-check-anti-theft-feature-expands-to-banking-apps/
3. Techlicious, *How Android 17 will protect your phone from thieves*. https://www.techlicious.com/blog/android-17-anti-theft-privacy-features/
4. Google, *Google Workspace Shared Signals Framework (SSF) integration guide* (closed beta). https://developers.google.com/workspace/shared-signals/api/ssf-api
5. Keycloak, *Shared Signals Framework (SSF)* (experimental). https://www.keycloak.org/securing-apps/ssf-support
6. Microsoft Learn, *Continuous access evaluation*. https://learn.microsoft.com/entra/identity/conditional-access/concept-continuous-access-evaluation
7. FIDO Alliance, *FIDO and the Shared Signals Framework* (October 2025). https://fidoalliance.org/wp-content/uploads/2025/10/fido-and-the-shared-signals-framework.pdf
8. A. Giacomello, L. Lassak, J. Hielscher, M. Golla, *Exploring the Complexities of Passkey Revocation*, ACM CCS 2026. https://maximiliangolla.com/files/2026/papers/passkey-revocation-extended.pdf
9. M. Adjedj, G. Couteau, A. Galansky, N. Makriyannis, O. Yomtov, *Stateless 2PC Signatures for Internet-Scale Authentication and Authorization*, ACM ASIACCS. https://eprint.iacr.org/2025/1475
10. OpenID Foundation, *Conformance testing for the Shared Signals Framework*. https://openid.net/certification/ssf_testing/
11. OpenID Foundation, *Shared Signals Framework 1.0* (final, August 2025). https://openid.net/specs/openid-sharedsignals-framework-1_0-final.html
12. OpenID Foundation, *CAEP 1.0* (final, August 2025). https://openid.net/specs/openid-caep-1_0.html
13. OpenID Foundation, *CAEP Interoperability Profile 1.0*. https://openid.net/specs/openid-caep-interoperability-profile-1_0.html
14. IETF RFC 8417 (Security Event Token), RFC 8935 (push delivery), RFC 8936 (poll delivery), RFC 6749 (OAuth 2.0), RFC 7638 (JWK thumbprint).
