"""Theft Signal Network adapters: Starling card freeze, Keycloak sign-out, Microsoft Graph session revoke."""

from __future__ import annotations

import json

import httpx
import pytest

from .conftest import event
from .test_ssf import wait_until


class FakeApis:
    """Fake Starling, Keycloak and Microsoft endpoints that record what PhoneHome asked them to do."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, str]] = []
        self.bodies: dict[str, object] = {}
        self.fail_with: int | None = None

    def __call__(self, request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        self.calls.append((request.method, url))
        if self.fail_with:
            return httpx.Response(self.fail_with)
        if url == "https://api-sandbox.starlingbank.com/api/v2/cards":
            assert request.headers["authorization"] == "Bearer starling-token"
            return httpx.Response(200, json={"cards": [{"cardUid": "11111111-aaaa-4bbb-8ccc-000000000001"},
                                                       {"cardUid": "11111111-aaaa-4bbb-8ccc-000000000002"},
                                                       {"cardUid": "../../accounts"}]})  # hostile value: must be skipped
        if url.startswith("https://api-sandbox.starlingbank.com/api/v2/cards/") and request.method == "PUT":
            self.bodies[url] = json.loads(request.content)
            return httpx.Response(204)
        if url == "https://sso.example.com/realms/home/protocol/openid-connect/token":
            assert b"client_credentials" in request.content
            return httpx.Response(200, json={"access_token": "kc-admin-token"})
        if url.startswith("https://sso.example.com/admin/realms/home/users?"):
            assert request.headers["authorization"] == "Bearer kc-admin-token"
            return httpx.Response(200, json=[{"id": "8f0e5a1c-1111-2222-3333-444455556666", "username": "dhairya"}])
        if url == "https://sso.example.com/admin/realms/home/users/8f0e5a1c-1111-2222-3333-444455556666/logout":
            return httpx.Response(204)
        if url == "https://login.microsoftonline.com/contoso.onmicrosoft.com/oauth2/v2.0/token":
            assert b"scope=https%3A%2F%2Fgraph.microsoft.com%2F.default" in request.content
            return httpx.Response(200, json={"access_token": "graph-token", "expires_in": 3599})
        if url == "https://graph.microsoft.com/v1.0/users/dhairya@contoso.onmicrosoft.com/revokeSignInSessions":
            assert request.headers["authorization"] == "Bearer graph-token"
            return httpx.Response(200, json={"value": True})
        return httpx.Response(404)


@pytest.fixture()
def apis(ctx):
    fake = FakeApis()
    ctx.http_transport = httpx.MockTransport(fake)
    return fake


def configure_all(owner) -> None:
    for name, config in {
        "starling": {"base_url": "https://api-sandbox.starlingbank.com", "access_token": "starling-token"},
        "keycloak": {"base_url": "https://sso.example.com", "realm": "home", "client_id": "phonehome", "username": "dhairya",
                     "client_secret": "kc-secret"},
        "msgraph": {"tenant_id": "contoso.onmicrosoft.com", "client_id": "app-id", "user": "dhairya@contoso.onmicrosoft.com",
                    "client_secret": "graph-secret"},
    }.items():
        response = owner.put(f"/api/signals/adapters/{name}", json={"enabled": True, "config": config})
        assert response.status_code == 200, response.text


def test_theft_runs_every_adapter(owner, ctx, device, apis):
    configure_all(owner)
    device.checkin(events=[event("guard_failed", app="Barclays")])
    wait_until(lambda: ctx.db.one("SELECT COUNT(*) AS n FROM signal_deliveries WHERE status = 'delivered'")["n"] == 3)

    frozen = sorted(url.rsplit("/cards/", 1)[1] for url in apis.bodies)
    assert frozen == ["11111111-aaaa-4bbb-8ccc-000000000001/controls/enabled", "11111111-aaaa-4bbb-8ccc-000000000002/controls/enabled"]
    assert all(body == {"enabled": False} for body in apis.bodies.values())
    assert ("POST", "https://sso.example.com/admin/realms/home/users/8f0e5a1c-1111-2222-3333-444455556666/logout") in apis.calls
    assert ("POST", "https://graph.microsoft.com/v1.0/users/dhairya@contoso.onmicrosoft.com/revokeSignInSessions") in apis.calls

    incident = owner.get("/api/signals").json()["incidents"][0]
    details = {d["target"]: d["detail"] for d in incident["deliveries"]}
    assert details == {"Starling Bank": "Froze 2 cards", "Keycloak": "Signed out of every Keycloak session",
                       "Microsoft Entra ID": "Revoked every Microsoft sign-in session"}
    assert incident["seconds_to_contain"] is not None


def test_adapter_secrets_are_write_only(owner, apis):
    configure_all(owner)
    text = json.dumps(owner.get("/api/signals").json())
    for secret in ("starling-token", "kc-secret", "graph-secret"):
        assert secret not in text
    starling = next(a for a in owner.get("/api/signals").json()["adapters"] if a["name"] == "starling")
    assert starling["secrets"] == {"access_token": True} and starling["ready"]
    # Saving again without the secret keeps it.
    owner.put("/api/signals/adapters/starling", json={"enabled": True, "config": {"base_url": "https://api-sandbox.starlingbank.com"}})
    assert next(a for a in owner.get("/api/signals").json()["adapters"] if a["name"] == "starling")["secrets"]["access_token"]


def test_adapter_test_button_changes_nothing(owner, apis):
    configure_all(owner)
    result = owner.post("/api/signals/adapters/starling/test").json()
    assert result == {"ok": True, "detail": "Connected: 2 cards found"}
    assert not apis.bodies  # no card was frozen
    assert owner.post("/api/signals/adapters/keycloak/test").json()["ok"]
    assert owner.post("/api/signals/adapters/msgraph/test").json() == {"ok": True, "detail": "Connected: token works"}


def test_adapter_validation(owner):
    bad = owner.put("/api/signals/adapters/keycloak", json={"enabled": False, "config": {"base_url": "http://sso.example.com"}})
    assert bad.status_code == 422
    assert owner.put("/api/signals/adapters/keycloak", json={"enabled": False, "config": {"realm": "../master"}}).status_code == 422
    assert owner.put("/api/signals/adapters/starling", json={"enabled": True, "config": {}}).status_code == 422  # no token yet
    assert owner.put("/api/signals/adapters/nope", json={"enabled": False}).status_code == 404


def test_access_denied_fails_and_outage_retries(owner, ctx, device, apis):
    owner.put("/api/signals/adapters/starling", json={"enabled": True, "config": {
        "base_url": "https://api-sandbox.starlingbank.com", "access_token": "starling-token"}})
    apis.fail_with = 403
    device.checkin(events=[event("guard_failed", app="Barclays")])
    wait_until(lambda: ctx.db.one("SELECT status FROM signal_deliveries")["status"] == "failed")
    assert "access denied" in ctx.db.one("SELECT detail FROM signal_deliveries")["detail"]

    owner.post(f"/api/devices/{device.device_id}/restore-trust")
    apis.fail_with = 503
    device.checkin(events=[event("guard_failed", app="Barclays")])
    wait_until(lambda: ctx.db.one("SELECT attempts FROM signal_deliveries ORDER BY id DESC LIMIT 1")["attempts"] == 1)
    row = ctx.db.one("SELECT status, detail FROM signal_deliveries ORDER BY id DESC LIMIT 1")
    assert row["status"] == "pending" and "busy or down" in row["detail"]
