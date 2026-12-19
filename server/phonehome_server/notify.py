"""Push alerts to the owner.

* ntfy (https://ntfy.sh): free push notifications with apps for iPhone and Android. Self-hostable.
* Webhook: a JSON POST that also works with Discord ("content") and Slack ("text") incoming webhooks.
"""

from __future__ import annotations

import logging
from typing import Any
from urllib.parse import urlsplit

import httpx

log = logging.getLogger("phonehome.notify")

PRIORITY = {"info": 2, "warning": 4, "critical": 5}
TAGS = {"info": ["information_source"], "warning": ["warning"], "critical": ["rotating_light"]}


def split_ntfy_url(url: str) -> tuple[str, str] | None:
    """'https://ntfy.sh/my-topic' -> ('https://ntfy.sh', 'my-topic')."""
    parts = urlsplit(url.strip())
    topic = parts.path.strip("/")
    if parts.scheme not in ("http", "https") or not parts.netloc or not topic or "/" in topic:
        return None
    return f"{parts.scheme}://{parts.netloc}", topic


def _map_link(lat: float, lon: float) -> str:
    return f"https://www.openstreetmap.org/?mlat={lat:.6f}&mlon={lon:.6f}#map=17/{lat:.6f}/{lon:.6f}"


async def deliver(alert: dict[str, Any], device_name: str | None, cfg: dict[str, str], public_url: str) -> list[str]:
    """Send one alert to every configured channel. Returns human-readable errors (empty list = success)."""
    errors: list[str] = []
    title = f"{device_name}: {alert['title']}" if device_name else alert["title"]
    message = alert.get("body") or alert["title"]
    has_location = alert.get("lat") is not None and alert.get("lon") is not None

    async with httpx.AsyncClient(timeout=8.0, follow_redirects=False) as client:
        ntfy_url = cfg.get("ntfy_url", "").strip()
        if ntfy_url:
            target = split_ntfy_url(ntfy_url)
            if target is None:
                errors.append("The ntfy URL should look like https://ntfy.sh/your-secret-topic")
            else:
                base, topic = target
                payload: dict[str, Any] = {
                    "topic": topic,
                    "title": title,
                    "message": message,
                    "priority": PRIORITY.get(alert["severity"], 3),
                    "tags": TAGS.get(alert["severity"], []),
                }
                if public_url:
                    payload["click"] = f"{public_url}/#device={alert.get('device_id') or ''}"
                if has_location:
                    payload["actions"] = [
                        {"action": "view", "label": "Open map", "url": _map_link(alert["lat"], alert["lon"])}
                    ]
                headers = {"Authorization": f"Bearer {cfg['ntfy_token']}"} if cfg.get("ntfy_token") else {}
                try:
                    response = await client.post(base + "/", json=payload, headers=headers)
                    if response.status_code >= 300:
                        errors.append(f"ntfy answered HTTP {response.status_code}")
                except httpx.HTTPError as exc:
                    errors.append(f"Couldn't reach ntfy ({exc.__class__.__name__})")

        webhook_url = cfg.get("webhook_url", "").strip()
        if webhook_url:
            text = f"[{alert['severity'].upper()}] {title}: {message}"
            if has_location:
                text += f" {_map_link(alert['lat'], alert['lon'])}"
            payload = {"content": text[:1900], "text": text, "source": "phonehome", "device": device_name, "alert": alert}
            try:
                response = await client.post(webhook_url, json=payload)
                if response.status_code >= 300:
                    errors.append(f"Webhook answered HTTP {response.status_code}")
            except httpx.HTTPError as exc:
                errors.append(f"Couldn't reach the webhook ({exc.__class__.__name__})")

    for error in errors:
        log.warning("alert delivery problem: %s", error)
    return errors
