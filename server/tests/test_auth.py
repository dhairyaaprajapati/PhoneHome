from __future__ import annotations

import time

from phonehome_server.security import totp_at

from .conftest import PASSWORD


def test_setup_requires_the_console_token(client, ctx):
    assert client.get("/api/status").json()["setup_required"] is True
    bad = client.post("/api/setup", json={"token": "guess", "username": "dhairya", "password": PASSWORD})
    assert bad.status_code == 403
    weak = client.post("/api/setup", json={"token": ctx.setup_token, "username": "dhairya", "password": "short"})
    assert weak.status_code == 422
    ok = client.post("/api/setup", json={"token": ctx.setup_token, "username": "dhairya", "password": PASSWORD})
    assert ok.status_code == 200
    assert ctx.setup_token is None and not ctx.setup_token_path.exists()
    assert client.get("/api/status").json()["setup_required"] is False
    again = client.post("/api/setup", json={"token": "x", "username": "other", "password": PASSWORD})
    assert again.status_code == 409


def test_session_cookie_is_hardened(client, ctx):
    response = client.post("/api/setup", json={"token": ctx.setup_token, "username": "dhairya", "password": PASSWORD})
    cookie = response.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=strict" in cookie
    raw_token = response.cookies.get("ph_session")
    stored = ctx.db.one("SELECT token_hash FROM sessions")["token_hash"]
    assert raw_token and stored != raw_token  # only a hash is stored


def test_login_logout_and_generic_errors(owner):
    owner.post("/api/logout")
    owner.cookies.clear()
    assert owner.get("/api/me").status_code == 401
    wrong_user = owner.post("/api/login", json={"username": "nobody", "password": PASSWORD})
    wrong_pass = owner.post("/api/login", json={"username": "dhairya", "password": "nope-nope-nope"})
    assert wrong_user.status_code == wrong_pass.status_code == 401
    assert wrong_user.json()["detail"] == wrong_pass.json()["detail"]  # no username enumeration
    ok = owner.post("/api/login", json={"username": "DHAIRYA", "password": PASSWORD})
    assert ok.status_code == 200
    assert owner.get("/api/me").json()["username"] == "dhairya"


def test_login_rate_limit(owner):
    owner.cookies.clear()
    for _ in range(5):
        assert owner.post("/api/login", json={"username": "dhairya", "password": "wrong-password"}).status_code == 401
    blocked = owner.post("/api/login", json={"username": "dhairya", "password": PASSWORD})
    assert blocked.status_code == 429  # even the right password waits out the lockout
    assert "Retry-After" in blocked.headers


def test_csrf_token_required_for_changes(owner):
    token = owner.headers.pop("X-CSRF-Token")
    assert owner.post("/api/pairing-codes").status_code == 403
    owner.headers["X-CSRF-Token"] = token
    assert owner.post("/api/pairing-codes").status_code == 200


def test_totp_enrolment_and_login(owner, ctx):
    setup = owner.post("/api/totp/setup").json()
    assert setup["uri"].startswith("otpauth://totp/") and setup["qr"].startswith("data:image/svg+xml")
    step = int(time.time() // 30)
    assert owner.post("/api/totp/enable", json={"code": "000000" if totp_at(setup["secret"], step) != "000000" else "111111"}).status_code == 400
    assert owner.post("/api/totp/enable", json={"code": totp_at(setup["secret"], step)}).status_code == 200

    owner.cookies.clear()
    needs_code = owner.post("/api/login", json={"username": "dhairya", "password": PASSWORD})
    assert needs_code.status_code == 401 and needs_code.json()["totp_required"] is True
    # The code used for enrolment can't be replayed.
    reused = owner.post("/api/login", json={"username": "dhairya", "password": PASSWORD, "totp": totp_at(setup["secret"], step)})
    assert reused.status_code == 401
    fresh = owner.post("/api/login", json={"username": "dhairya", "password": PASSWORD, "totp": totp_at(setup["secret"], step + 1)})
    assert fresh.status_code == 200


def test_security_headers_on_dashboard(client):
    response = client.get("/")
    assert response.status_code == 200
    csp = response.headers["content-security-policy"]
    assert "script-src 'self'" in csp and "frame-ancestors 'none'" in csp
    assert response.headers["x-frame-options"] == "DENY"
    assert client.get("/api/status").headers["cache-control"] == "no-store"


def test_audit_log_records_owner_actions(owner):
    owner.post("/api/pairing-codes")
    actions = [entry["action"] for entry in owner.get("/api/audit").json()["entries"]]
    assert "setup" in actions and "pairing_code_created" in actions
