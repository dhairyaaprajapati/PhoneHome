# Demo Bank

A pretend bank that listens to PhoneHome's theft signals. It is an OpenID Shared Signals (SSF 1.0) receiver, written from the specifications rather than from the PhoneHome server code, so it doubles as an interoperability check of the transmitter.

- **Customer app:** a mobile banking screen with a balance, a card, payments and "forgot password? text me a code".
- **Fraud desk:** every signal as it arrives, and what the bank did about it.
- **Push endpoint** (`POST /ssf/events`, RFC 8935). Each SET is checked for:
  - the agreed authorization header;
  - `typ secevent+jwt`;
  - RS256 only;
  - the key from the transmitter's `jwks_uri`;
  - the signature, `iss`, `aud` and the `iat` window;
  - exactly one event;
  - a `jti` it hasn't seen before (a replay is accepted again but acted on once).

  Anything wrong gets an RFC 8935 error code. Poll delivery (RFC 8936) works too: run with `--delivery poll`.

![Demo Bank before the theft: signed in, and the fraud desk has verified its stream](../docs/screenshots/demobank-before.png)

What each signal does:

| Signal | Demo Bank |
|---|---|
| `session-revoked` | Ends every session; the app says why |
| `credential-change` (`phone-sms`, `revoke`) | Pauses text-message codes and password resets |
| `device-compliance-change` to `not-compliant` | Freezes the card |
| `risk-level-change` | `MEDIUM`: extra checks on new payees. `HIGH`: sign-in paused. `LOW`: sign-in and text codes back. The card stays frozen until the customer unfreezes it |

Run it on its own (the easy way is `python demo/theft_signals_demo.py` from the repository root):

```bash
pip install -r requirements.txt
DEMOBANK_CLIENT_ID=phc_... DEMOBANK_CLIENT_SECRET=... python -m demobank   # credentials from PhoneHome: Theft signals > Link a service
```

After a theft, even signing in from another device is paused until the owner confirms the phone is back:

<img src="../docs/screenshots/demobank-mobile-blocked.png" alt="Sign-in paused after a theft report" width="300">

The demo customer is `dhairya@example.com` with the password `demo-password`, and none of it is real money. Change the email with `--email`, and use the same email when you link the service in PhoneHome. Tests: `pytest`, run from this folder. They need the server's packages, and include an end-to-end run of both servers.
