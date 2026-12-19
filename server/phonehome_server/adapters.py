"""Direct actions for services that don't speak Shared Signals yet.

Most banks and identity providers can't receive CAEP events today, so when a theft is confirmed
PhoneHome also calls their own APIs, with credentials you configure:

* Starling Bank: freeze every card (public API, personal access token)
* Keycloak: sign the user out of every session (admin REST API, service account). Keycloak then
  sends its own CAEP session-revoked events to its apps, so the signal travels on.
* Microsoft Entra ID: revoke every sign-in session (Microsoft Graph revokeSignInSessions)

Each action runs once per theft, is retried on network errors, and never undoes itself: unfreezing
cards stays a decision for you, in your bank's app.
"""

from __future__ import annotations

import json
import re
import time
from typing import TYPE_CHECKING, Any
from urllib.parse import quote, urlsplit

import httpx

from . import ssf
from .security import now

if TYPE_CHECKING:
    import sqlite3

    from .context import Context

UID_RE = re.compile(r"[A-Za-z0-9-]{6,64}")
REALM_RE = re.compile(r"[A-Za-z0-9_.-]{1,100}")
TENANT_RE = re.compile(r"[A-Za-z0-9.-]{1,100}")
MS_LOGIN = "https://login.microsoftonline.com"
MS_GRAPH = "https://graph.microsoft.com/v1.0"

ADAPTERS: dict[str, dict[str, Any]] = {
    "starling": {
        "label": "Starling Bank", "action": "Freeze every card",
        "fields": {"base_url": "https://api.starlingbank.com"}, "secrets": ["access_token"],
        "help": "A personal access token from the Starling developer portal with card read and card-control scopes."
                " Use https://api-sandbox.starlingbank.com to practise with the sandbox.",
    },
    "keycloak": {
        "label": "Keycloak", "action": "Sign out of every session",
        "fields": {"base_url": "", "realm": "", "client_id": "", "username": ""}, "secrets": ["client_secret"],
        "help": "A confidential client whose service account has the realm-management manage-users role.",
    },
    "msgraph": {
        "label": "Microsoft Entra ID", "action": "Revoke every sign-in session",
        "fields": {"tenant_id": "", "client_id": "", "user": ""}, "secrets": ["client_secret"],
        "help": "An app registration with the User.RevokeSessions.All application permission and admin consent."
                " User is the object ID or sign-in name.",
    },
}


class AdapterError(Exception):
    def __init__(self, detail: str, retry: bool = False) -> None:
        super().__init__(detail)
        self.detail = detail
        self.retry = retry


# ---------------------------------------------------------------------------
# Configuration (secrets are stored server-side and never sent back to the browser)
# ---------------------------------------------------------------------------


def _stored(ctx: Context, name: str) -> tuple[bool, dict[str, str]]:
    row = ctx.db.one("SELECT enabled, config_json FROM adapters WHERE name = ?", (name,))
    if row is None:
        return False, dict(ADAPTERS[name]["fields"])
    return bool(row["enabled"]), {**ADAPTERS[name]["fields"], **json.loads(row["config_json"])}


def _ready(name: str, config: dict[str, str]) -> bool:
    spec = ADAPTERS[name]
    return all(config.get(key) for key in list(spec["fields"]) + spec["secrets"])


def _check_value(name: str, key: str, value: str, allow_http: bool) -> str:
    value = value.strip()
    if any(ord(ch) < 32 for ch in value) or len(value) > 4096:
        raise ValueError(f"{key} contains characters that aren't allowed")
    if not value:
        return value
    if key == "base_url":
        parts = urlsplit(value)
        local = parts.hostname in ("localhost", "127.0.0.1", "::1")
        if not parts.hostname or parts.username or not (parts.scheme == "https" or (parts.scheme == "http" and (local or allow_http))):
            raise ValueError("base_url must be an https:// address")
        return value.rstrip("/")
    if key == "realm" and not REALM_RE.fullmatch(value):
        raise ValueError("realm may only contain letters, digits, dots, dashes and underscores")
    if key == "tenant_id" and not TENANT_RE.fullmatch(value):
        raise ValueError("tenant_id must be a directory ID or a domain")
    if key in ("client_id", "username", "user") and len(value) > 200:
        raise ValueError(f"{key} is too long")
    return value


def save(ctx: Context, name: str, enabled: bool, values: dict[str, str | None]) -> None:
    spec = ADAPTERS[name]
    _, config = _stored(ctx, name)
    for key, value in values.items():
        if key not in spec["fields"] and key not in spec["secrets"]:
            raise ValueError(f"{name} has no setting called {key}")
        if key in spec["secrets"] and not value:
            continue  # empty or missing keeps the stored secret
        config[key] = _check_value(name, key, value or "", ctx.settings.ssf_allow_http)
    if enabled and not _ready(name, config):
        raise ValueError("Fill in every field before switching this on")
    ctx.db.run(
        "INSERT INTO adapters (name, enabled, config_json, updated_at) VALUES (?, ?, ?, ?)"
        " ON CONFLICT(name) DO UPDATE SET enabled = excluded.enabled, config_json = excluded.config_json, updated_at = excluded.updated_at",
        (name, int(enabled), json.dumps(config), now()),
    )


def view(ctx: Context) -> list[dict[str, Any]]:
    out = []
    for name, spec in ADAPTERS.items():
        enabled, config = _stored(ctx, name)
        out.append({
            "name": name, "label": spec["label"], "action": spec["action"], "help": spec["help"], "enabled": enabled,
            "ready": _ready(name, config),
            "fields": {key: config.get(key, "") for key in spec["fields"]},
            "secrets": {key: bool(config.get(key)) for key in spec["secrets"]},
        })
    return out


def queue_actions(ctx: Context, incident_id: int) -> int:
    count = 0
    t = time.time()
    for name, spec in ADAPTERS.items():
        enabled, config = _stored(ctx, name)
        if not (enabled and _ready(name, config)):
            continue
        ctx.db.run(
            "INSERT INTO signal_deliveries (incident_id, target, kind, event_type, status, created_at, next_attempt)"
            " VALUES (?, ?, 'adapter', ?, 'pending', ?, ?)",
            (incident_id, spec["label"], name, t, t),
        )
        count += 1
    return count


# ---------------------------------------------------------------------------
# Running the actions
# ---------------------------------------------------------------------------


def _expect(response: httpx.Response, doing: str) -> None:
    code = response.status_code
    if 200 <= code < 300:
        return
    if code in (401, 403):
        raise AdapterError(f"Couldn't {doing}: access denied (HTTP {code}). Check the credentials and permissions.")
    if code == 429 or code >= 500:
        raise AdapterError(f"Couldn't {doing}: the service is busy or down (HTTP {code})", retry=True)
    raise AdapterError(f"Couldn't {doing} (HTTP {code})")


async def _starling(config: dict[str, str], client: httpx.AsyncClient, dry_run: bool) -> str:
    base = config["base_url"]
    headers = {"Authorization": f"Bearer {config['access_token']}", "Accept": "application/json"}
    response = await client.get(f"{base}/api/v2/cards", headers=headers)
    _expect(response, "list your Starling cards")
    cards = response.json().get("cards", [])
    uids = [str(card.get("cardUid")) for card in cards if isinstance(card, dict) and UID_RE.fullmatch(str(card.get("cardUid", "")))]
    if dry_run:
        return f"Connected: {len(uids)} card{'s' if len(uids) != 1 else ''} found"
    for uid in uids:
        response = await client.put(f"{base}/api/v2/cards/{uid}/controls/enabled", json={"enabled": False}, headers=headers)
        _expect(response, "freeze a Starling card")
    return f"Froze {len(uids)} card{'s' if len(uids) != 1 else ''}"


async def _keycloak(config: dict[str, str], client: httpx.AsyncClient, dry_run: bool) -> str:
    base, realm = config["base_url"], quote(config["realm"], safe="")
    response = await client.post(
        f"{base}/realms/{realm}/protocol/openid-connect/token",
        data={"grant_type": "client_credentials", "client_id": config["client_id"], "client_secret": config["client_secret"]},
    )
    _expect(response, "get a Keycloak token")
    headers = {"Authorization": f"Bearer {response.json()['access_token']}"}
    response = await client.get(f"{base}/admin/realms/{realm}/users", params={"username": config["username"], "exact": "true"}, headers=headers)
    _expect(response, "find your Keycloak user")
    users = response.json()
    if not isinstance(users, list) or not users or not UID_RE.fullmatch(str(users[0].get("id", ""))):
        raise AdapterError(f"No Keycloak user called {config['username']}")
    if dry_run:
        return "Connected: token works and the user was found"
    response = await client.post(f"{base}/admin/realms/{realm}/users/{users[0]['id']}/logout", headers=headers)
    _expect(response, "sign you out of Keycloak")
    return "Signed out of every Keycloak session"


async def _msgraph(config: dict[str, str], client: httpx.AsyncClient, dry_run: bool) -> str:
    response = await client.post(
        f"{MS_LOGIN}/{config['tenant_id']}/oauth2/v2.0/token",
        data={"grant_type": "client_credentials", "client_id": config["client_id"], "client_secret": config["client_secret"],
              "scope": "https://graph.microsoft.com/.default"},
    )
    _expect(response, "get a Microsoft token")
    token = response.json()["access_token"]
    if dry_run:
        return "Connected: token works"
    response = await client.post(f"{MS_GRAPH}/users/{quote(config['user'], safe='@')}/revokeSignInSessions",
                                 headers={"Authorization": f"Bearer {token}"})
    _expect(response, "revoke your Microsoft sessions")
    return "Revoked every Microsoft sign-in session"


RUNNERS = {"starling": _starling, "keycloak": _keycloak, "msgraph": _msgraph}


async def run(name: str, config: dict[str, str], client: httpx.AsyncClient, dry_run: bool = False) -> str:
    try:
        return await RUNNERS[name](config, client, dry_run)
    except httpx.HTTPError as exc:
        raise AdapterError(f"Couldn't reach {ADAPTERS[name]['label']} ({type(exc).__name__})", retry=True) from exc
    except (KeyError, ValueError, TypeError, AttributeError) as exc:
        raise AdapterError(f"Unexpected answer from {ADAPTERS[name]['label']}") from exc


async def run_delivery(ctx: Context, client: httpx.AsyncClient, row: sqlite3.Row) -> None:
    name = row["event_type"]
    attempts = row["attempts"] + 1
    enabled, config = _stored(ctx, name)
    if not (enabled and _ready(name, config)):
        ssf.finish(ctx, row, "dropped", attempts, "Switched off before it ran")
        return
    try:
        detail = await run(name, config, client)
    except AdapterError as exc:
        if exc.retry:
            ssf.retry_later(ctx, row, attempts, exc.detail)
        else:
            ssf.finish(ctx, row, "failed", attempts, exc.detail)
        return
    ssf.finish(ctx, row, "delivered", attempts, detail)


async def test(ctx: Context, name: str) -> str:
    """Check the credentials without changing anything."""
    _, config = _stored(ctx, name)
    if not _ready(name, config):
        raise AdapterError("Fill in every field first")
    async with httpx.AsyncClient(transport=ctx.http_transport, timeout=httpx.Timeout(10.0), follow_redirects=False) as client:
        return await run(name, config, client, dry_run=True)
