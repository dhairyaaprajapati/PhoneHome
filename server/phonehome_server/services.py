"""Business logic shared by the dashboard API, the device API and the background monitor."""

from __future__ import annotations

import asyncio
import datetime as dt
import json
import logging
import secrets
import sqlite3
from pathlib import Path
from typing import Any

from . import notify, signals, ssf
from .context import Context
from .models import EventIn, LocationIn, ResultIn
from .security import MAX_CLOCK_SKEW, now, write_private_file

log = logging.getLogger("phonehome")

DEFAULT_SETTINGS: dict[str, str] = {
    "ntfy_url": "",
    "ntfy_token": "",  # nosec B105 - empty default, not a credential
    "webhook_url": "",
    "retention_days": "30",
    "offline_minutes": "5",
    "auto_lost_failed_unlocks": "0",
    "auto_lost_on_guard_fail": "1",
    "default_lost_message": "This phone has been reported lost. Please contact the owner.",
    "default_lost_contact": "",
    # Theft Signal Network
    "signals_enabled": "1",       # broadcast theft signals to linked services
    "signals_auto_high": "1",     # strong evidence (a failed Bank Guard check...) counts as stolen without asking
    "owner_email": "",            # default way linked services know you
}

# How the phone behaves in each mode (sent to it with every response).
NORMAL_HEARTBEAT = 15 * 60   # location report every 15 minutes
LOST_HEARTBEAT = 30          # ... every 30 seconds in Lost Mode
NORMAL_POLL_WAIT = 50        # long-poll: commands arrive within a second or two
LOST_POLL_WAIT = 25
LOST_OFFLINE_LIMIT = 180     # in Lost Mode, 3 minutes of silence already raises an alert

REDELIVER_AFTER = 90         # a delivered command with no result is offered again after this many seconds
MAX_DELIVERY_ATTEMPTS = 5
MAX_STATUS_BYTES = 8_192


# ---------------------------------------------------------------------------
# Settings
# ---------------------------------------------------------------------------


def get_settings(ctx: Context) -> dict[str, str]:
    merged = dict(DEFAULT_SETTINGS)
    merged.update({row["key"]: row["value"] for row in ctx.db.all("SELECT key, value FROM settings")})
    return merged


def save_settings(ctx: Context, values: dict[str, str]) -> None:
    with ctx.db.tx() as c:
        for key, value in values.items():
            c.execute(
                "INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (key, value),
            )


def setting_int(cfg: dict[str, str], key: str) -> int:
    try:
        return int(cfg.get(key, DEFAULT_SETTINGS.get(key, "0")))
    except ValueError:
        return int(DEFAULT_SETTINGS.get(key, "0") or 0)


# ---------------------------------------------------------------------------
# Audit log and alerts
# ---------------------------------------------------------------------------


def audit(ctx: Context, actor: str, action: str, detail: str = "", ip: str | None = None, ua: str | None = None) -> None:
    ctx.db.run(
        "INSERT INTO audit (ts, actor, action, detail, ip, user_agent) VALUES (?, ?, ?, ?, ?, ?)",
        (now(), actor, action, detail[:500], ip, (ua or "")[:200]),
    )


def raise_alert(
    ctx: Context,
    device: sqlite3.Row | None,
    severity: str,
    kind: str,
    title: str,
    body: str = "",
    lat: float | None = None,
    lon: float | None = None,
    event_uid: str | None = None,
) -> dict[str, Any]:
    device_id = device["id"] if device is not None else None
    ts = now()
    photo_id = None
    if device_id and event_uid and kind == "guard":  # the photo may arrive before or after the event; link either way
        photo = ctx.db.one("SELECT id FROM photos WHERE device_id = ? AND event_uid = ? ORDER BY id DESC", (device_id, event_uid))
        photo_id = photo["id"] if photo else None
    cursor = ctx.db.run(
        "INSERT INTO alerts (device_id, ts, severity, kind, title, body, lat, lon, event_uid, photo_id)"
        " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (device_id, ts, severity, kind, title, body, lat, lon, event_uid, photo_id),
    )
    alert = {
        "id": cursor.lastrowid, "device_id": device_id, "ts": ts, "severity": severity, "kind": kind,
        "title": title, "body": body, "lat": lat, "lon": lon, "acknowledged": False,
        "event_uid": event_uid, "photo_id": photo_id,
    }
    log.info("alert [%s] %s: %s", severity, title, body)
    ctx.hub.publish({"type": "alert", "alert": alert})
    _schedule_push(ctx, alert, device["name"] if device is not None else None)
    return alert


def _schedule_push(ctx: Context, alert: dict[str, Any], device_name: str | None) -> None:
    cfg = get_settings(ctx)
    if not (cfg.get("ntfy_url") or cfg.get("webhook_url")):
        return
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:  # called outside the event loop (e.g. from a script)
        return
    task = loop.create_task(notify.deliver(alert, device_name, cfg, ctx.settings.public_url))
    ctx.background.add(task)
    task.add_done_callback(ctx.background.discard)


def human_duration(seconds: float) -> str:
    seconds = int(max(0, seconds))
    if seconds < 60:
        return f"{seconds} s"
    minutes = seconds // 60
    if minutes < 60:
        return f"{minutes} min"
    hours, minutes = divmod(minutes, 60)
    if hours < 48:
        return f"{hours} h {minutes} min" if minutes else f"{hours} h"
    return f"{hours // 24} days"


# ---------------------------------------------------------------------------
# Devices
# ---------------------------------------------------------------------------


def get_device(ctx: Context, device_id: str) -> sqlite3.Row | None:
    return ctx.db.one("SELECT * FROM devices WHERE id = ? AND revoked = 0", (device_id,))


def device_config(device: sqlite3.Row) -> dict[str, Any]:
    lost = device["mode"] == "lost"
    return {
        "mode": device["mode"],
        "heartbeat_seconds": LOST_HEARTBEAT if lost else NORMAL_HEARTBEAT,
        "poll_wait_seconds": LOST_POLL_WAIT if lost else NORMAL_POLL_WAIT,
        "lost": {
            "message": device["lost_message"] or "",
            "contact": device["lost_contact"] or "",
            "siren": bool(device["lost_siren"]),
        },
        "server_time": now(),
    }


def mark_seen(ctx: Context, device: sqlite3.Row, ip: str) -> sqlite3.Row:
    t = now()
    ctx.db.run("UPDATE devices SET last_seen = ?, last_ip = ?, online = 1 WHERE id = ?", (t, ip, device["id"]))
    if not device["online"] and device["last_seen"]:
        raise_alert(
            ctx, device, "info", "online", "Back online",
            f"Reconnected after {human_duration(t - device['last_seen'])} without contact.",
            device["last_lat"], device["last_lon"],
        )
    ctx.hub.publish({"type": "device", "device_id": device["id"]})
    return ctx.db.one("SELECT * FROM devices WHERE id = ?", (device["id"],))  # type: ignore[return-value]


def record_location(c: sqlite3.Connection, device_id: str, loc: LocationIn, source: str) -> None:
    t = now()
    fix_ts = int(loc.time / 1000) if loc.time else t
    if fix_ts > t + MAX_CLOCK_SKEW:  # phone clock in the future: trust ours instead
        fix_ts = t
    c.execute(
        "INSERT INTO locations (device_id, ts, lat, lon, accuracy, altitude, speed, bearing, provider, source)"
        " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (device_id, fix_ts, loc.lat, loc.lon, loc.accuracy, loc.altitude, loc.speed, loc.bearing, loc.provider, source),
    )
    # Queued events can carry older fixes; only a newer fix replaces the "current" position.
    c.execute(
        "UPDATE devices SET last_lat = ?, last_lon = ?, last_accuracy = ?, last_fix_at = ?"
        " WHERE id = ? AND (last_fix_at IS NULL OR last_fix_at <= ?)",
        (loc.lat, loc.lon, loc.accuracy, fix_ts, device_id, fix_ts),
    )


def _short(value: Any, limit: int = 40) -> str:
    return str(value if value is not None else "")[:limit]


def apply_status(ctx: Context, device: sqlite3.Row, status: dict[str, Any]) -> None:
    raw = json.dumps(status, separators=(",", ":"))
    if len(raw) > MAX_STATUS_BYTES:
        raw = json.dumps({"error": "status too large"})
        status = {}
    sim = status.get("sim") if isinstance(status.get("sim"), dict) else {}
    battery = status.get("battery") if isinstance(status.get("battery"), dict) else {}
    sim_state = _short(sim.get("state"), 20) or None
    if sim_state in ("starting", "unknown", "not_ready"):
        sim_state = None  # transient (e.g. just after boot): keep comparing against the last real state
    sim_operator = _short(sim.get("operator"), 16) or None
    operator_name = _short(sim.get("operator_name"), 40)

    ctx.db.run(
        "UPDATE devices SET status_json = ?, sim_state = COALESCE(?, sim_state),"
        " sim_operator = COALESCE(?, sim_operator), app_version = COALESCE(?, app_version),"
        " os_version = COALESCE(?, os_version), model = COALESCE(?, model) WHERE id = ?",
        (
            raw, sim_state, sim_operator, _short(status.get("app_version"), 20) or None,
            _short(status.get("os"), 40) or None, _short(status.get("model"), 80) or None, device["id"],
        ),
    )

    lost = device["mode"] == "lost"
    lat, lon = device["last_lat"], device["last_lon"]
    # SIM swap detection, compared against what this phone reported before.
    if device["sim_state"] == "ready" and sim_state == "absent":
        raise_alert(ctx, device, "critical" if lost else "warning", "sim", "SIM card removed",
                    "The SIM was taken out. Data may continue over Wi-Fi.", lat, lon)
        signals.escalate(ctx, device, "high" if lost else "medium", "sim_removed", "SIM card removed")
    elif sim_operator and device["sim_operator"] and sim_operator != device["sim_operator"]:
        raise_alert(ctx, device, "critical", "sim", "SIM card changed",
                    f"Network changed from {device['sim_operator']} to {sim_operator} {operator_name}".strip() + ".",
                    lat, lon)
        signals.escalate(ctx, device, "high" if lost else "medium", "sim_changed", "SIM card swapped")

    level = battery.get("level")
    if (
        lost and isinstance(level, (int, float)) and level <= 15
        and not battery.get("charging") and not device["low_batt_alerted"]
    ):
        ctx.db.run("UPDATE devices SET low_batt_alerted = 1 WHERE id = ?", (device["id"],))
        raise_alert(ctx, device, "warning", "battery", f"Battery low ({int(level)}%)",
                    "The phone may switch off soon. Its last location stays on the map.", lat, lon)


def set_lost_mode(
    ctx: Context, device_id: str, enabled: bool, message: str | None = None,
    contact: str | None = None, siren: bool = False,
) -> None:
    if enabled:
        cfg = get_settings(ctx)
        ctx.db.run(
            "UPDATE devices SET mode = 'lost', lost_message = ?, lost_contact = ?, lost_siren = ?,"
            " lost_since = COALESCE(lost_since, ?), low_batt_alerted = 0 WHERE id = ?",
            (
                (message or "").strip() or cfg["default_lost_message"],
                (contact or "").strip() or cfg["default_lost_contact"],
                int(siren), now(), device_id,
            ),
        )
    else:
        ctx.db.run("UPDATE devices SET mode = 'normal', lost_since = NULL, lost_siren = 0 WHERE id = ?", (device_id,))
    ctx.hub.wake_device(device_id)  # a waiting long-poll returns at once with the new mode
    ctx.hub.publish({"type": "device", "device_id": device_id})


# ---------------------------------------------------------------------------
# Events reported by the phone
# ---------------------------------------------------------------------------


def handle_event(ctx: Context, device: sqlite3.Row, ev: EventIn) -> None:
    try:
        with ctx.db.tx() as c:
            c.execute(
                "INSERT INTO events (device_id, event_uid, type, ts, received_at, data_json) VALUES (?, ?, ?, ?, ?, ?)",
                (device["id"], ev.id, ev.type, ev.ts, now(), json.dumps(ev.data, separators=(",", ":"))[:4000]),
            )
            if ev.location is not None:
                record_location(c, device["id"], ev.location, f"event:{ev.type}"[:32])
    except sqlite3.IntegrityError:
        return  # the phone re-sent an event we already processed (e.g. a lost response): ignore it

    lost = device["mode"] == "lost"
    sev = "critical" if lost else "warning"
    lat, lon = (ev.location.lat, ev.location.lon) if ev.location else (device["last_lat"], device["last_lon"])
    data = ev.data

    def theft(level: str, trigger: str, reason: str) -> None:
        # Theft Signal Network: evidence from the phone raises the risk level at every linked service.
        signals.escalate(ctx, device, level, trigger, reason, detected_at=float(ev.ts))

    def alert(severity: str, kind: str, title: str, body: str) -> None:
        raise_alert(ctx, device, severity, kind, title, body, lat, lon, event_uid=ev.id)

    def auto_lost(reason: str, body: str) -> None:
        set_lost_mode(ctx, device["id"], True)
        audit(ctx, "system", "lost_mode_on", f"automatic: {reason}")
        alert("critical", "lost_mode", "Lost Mode switched on automatically", body)

    if ev.type == "boot":
        before_unlock = " before anyone unlocked it" if data.get("locked") else ""
        alert(sev, "power", "Phone switched on", f"PhoneHome started after a reboot{before_unlock}.")
    elif ev.type == "shutdown":
        alert(sev, "power", "Phone is switching off", "Its location was captured just before power-off.")
    elif ev.type == "airplane_mode" and data.get("enabled"):
        alert(sev, "network", "Airplane mode turned on", "The phone will go quiet until airplane mode is turned off.")
    elif ev.type == "failed_unlock":
        attempts = min(int(data.get("attempts") or 1), 9999) if str(data.get("attempts") or 1).isdigit() else 1
        plural = "s" if attempts != 1 else ""
        alert(sev, "unlock", f"Wrong screen-lock PIN ({attempts} failed attempt{plural})", "Someone is trying to unlock the phone.")
        threshold = setting_int(get_settings(ctx), "auto_lost_failed_unlocks")
        if threshold and attempts >= threshold and not lost:
            auto_lost(f"{attempts} failed unlocks", f"{attempts} wrong PIN attempts reached your limit of {threshold}.")
            theft("medium", "failed_unlocks", f"{attempts} wrong PIN attempts")
    elif ev.type == "unlock_success" and lost:
        alert("critical", "unlock", "Unlocked during Lost Mode",
              "Someone who knows your PIN unlocked the phone. Protected apps stay locked.")
        theft("high", "unlocked_while_lost", "Unlocked with the PIN during Lost Mode")
    elif ev.type == "guard_failed":
        # Bank Guard: fingerprint/face and the owner pattern both failed in front of a protected app.
        app = _short(data.get("app") or data.get("package") or "a protected app", 60)
        in_app = data.get("context") == "phonehome"
        title = "Failed owner check in PhoneHome" if in_app else f"Failed owner check: {app}"
        doing = "tried to change PhoneHome's protection" if in_app else f"tried to open {app}"
        photo = " A photo of them was taken." if data.get("photo") else ""
        alert("critical", "guard", title,
              f"Someone {doing} but failed the fingerprint/face check and the owner pattern, so the phone locked itself.{photo}")
        if setting_int(get_settings(ctx), "auto_lost_on_guard_fail") and not lost:
            auto_lost("failed owner check", "Someone failed the owner check, so tracking is now every 30 seconds.")
        theft("high", "bank_guard_failed", f"Failed the Bank Guard owner check ({app})" if not in_app else "Failed the owner check in PhoneHome")
    elif ev.type == "biometrics_changed":
        # The Keystore destroyed the biometric-bound key. Adding a fingerprint needs only the screen-lock PIN,
        # which is exactly what a shoulder-surfing thief has, so this is treated as an attack until you say otherwise.
        alert("critical", "biometrics", "Fingerprint or face added on the phone",
              "A fingerprint or face was added or removed, or the screen lock was turned off. Bank Guard no longer"
              " accepts fingerprints or faces, only your owner pattern. If this wasn't you, switch on Lost Mode.")
        theft("high" if lost else "medium", "biometrics_changed", "Fingerprint or face added")
    elif ev.type == "biometrics_trusted":
        alert("info", "biometrics", "New fingerprints trusted on the phone",
              "The current fingerprints and faces were confirmed in the PhoneHome app with your owner pattern.")
    elif ev.type == "guard_unavailable":
        alert("warning", "guard", "Bank Guard couldn't show its check",
              "“Display over other apps” is off, so PhoneHome locked the phone instead. Turn it back on in the PhoneHome app.")
    elif ev.type == "admin_disable_requested":
        alert("critical", "tamper", "Someone tried to remove PhoneHome's admin rights", "The screen was locked straight away.")
        theft("high" if lost else "medium", "tamper", "Tried to remove PhoneHome's admin rights")
    elif ev.type == "admin_disabled":
        alert("critical", "tamper", "Device admin turned off", "Remote lock won't work until it is switched back on in the app.")
    elif ev.type == "shield_block":
        app = _short(data.get("app") or data.get("package") or "a protected app", 60)
        alert("critical", "shield", f"Blocked: {app}", "Opened during Lost Mode, so the phone locked itself instantly.")
        theft("high", "shield_block", f"Opened {app} during Lost Mode")
    elif ev.type in ("recovery_pin_failed", "owner_secret_failed"):
        alert("warning", "tamper", "Wrong owner pattern", "Someone tried to change PhoneHome's protection on the phone.")
    elif ev.type == "protection_stopped":
        alert("warning", "tamper", "Protection turned off on the phone", "Stopped from the app after the owner check.")
    elif ev.type == "lost_mode_cleared":
        if lost:
            set_lost_mode(ctx, device["id"], False)
        alert("warning", "lost_mode", "Lost Mode turned off on the phone", "Turned off on the phone after the owner check.")
    ctx.hub.publish({"type": "device", "device_id": device["id"]})


# ---------------------------------------------------------------------------
# Intruder photos
# ---------------------------------------------------------------------------


def photos_dir(ctx: Context) -> Path:
    directory = ctx.settings.data_dir / "photos"
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    return directory


def save_photo(ctx: Context, device: sqlite3.Row, event_uid: str, data: bytes) -> int:
    """Store a JPEG from the phone (the caller has already authenticated and validated it)."""
    name = f"{device['id']}-{secrets.token_hex(8)}.jpg"  # server-chosen name: nothing from the request touches the path
    write_private_file(photos_dir(ctx) / name, data)
    cursor = ctx.db.run(
        "INSERT INTO photos (device_id, event_uid, ts, file, size) VALUES (?, ?, ?, ?, ?)",
        (device["id"], event_uid, now(), name, len(data)),
    )
    photo_id = int(cursor.lastrowid or 0)
    ctx.db.run(
        "UPDATE alerts SET photo_id = ? WHERE device_id = ? AND event_uid = ? AND kind = 'guard' AND photo_id IS NULL",
        (photo_id, device["id"], event_uid),
    )
    ctx.hub.publish({"type": "photo", "device_id": device["id"], "photo_id": photo_id})
    return photo_id


# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------


def validate_command_params(ctype: str, params: dict[str, Any]) -> dict[str, Any]:
    if ctype == "ring":
        seconds = params.get("seconds", 30)
        if not isinstance(seconds, int) or not 5 <= seconds <= 300:
            raise ValueError("seconds must be a whole number between 5 and 300")
        return {"seconds": seconds}
    if ctype == "message":
        text = str(params.get("text") or "").strip()
        if not 1 <= len(text) <= 300:
            raise ValueError("text must be 1-300 characters")
        return {"text": text, "contact": str(params.get("contact") or "").strip()[:80]}
    return {}


def _command_dict(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "id": row["id"], "type": row["type"], "params": json.loads(row["params_json"]), "status": row["status"],
        "attempts": row["attempts"], "created_at": row["created_at"], "delivered_at": row["delivered_at"],
        "completed_at": row["completed_at"], "detail": row["detail"],
    }


def create_command(ctx: Context, device_id: str, ctype: str, params: dict[str, Any]) -> dict[str, Any]:
    cursor = ctx.db.run(
        "INSERT INTO commands (device_id, type, params_json, created_at) VALUES (?, ?, ?, ?)",
        (device_id, ctype, json.dumps(params), now()),
    )
    ctx.hub.wake_device(device_id)
    ctx.hub.publish({"type": "command", "device_id": device_id})
    return _command_dict(ctx.db.one("SELECT * FROM commands WHERE id = ?", (cursor.lastrowid,)))  # type: ignore[arg-type]


def take_commands(ctx: Context, device_id: str) -> list[dict[str, Any]]:
    """Hand pending commands to the phone. At-least-once delivery; the phone de-duplicates by id."""
    t = now()
    with ctx.db.tx() as c:
        rows = c.execute(
            "SELECT * FROM commands WHERE device_id = ? AND (status = 'pending'"
            " OR (status = 'delivered' AND delivered_at < ? AND attempts < ?)) ORDER BY id",
            (device_id, t - REDELIVER_AFTER, MAX_DELIVERY_ATTEMPTS),
        ).fetchall()
        for row in rows:
            c.execute("UPDATE commands SET status = 'delivered', delivered_at = ?, attempts = attempts + 1 WHERE id = ?", (t, row["id"]))
    if rows:
        ctx.hub.publish({"type": "command", "device_id": device_id})
    return [{"id": r["id"], "type": r["type"], "params": json.loads(r["params_json"])} for r in rows]


def complete_command(ctx: Context, device_id: str, result: ResultIn) -> None:
    ctx.db.run(
        "UPDATE commands SET status = ?, completed_at = ?, detail = ?"
        " WHERE id = ? AND device_id = ? AND status IN ('pending', 'delivered')",
        (result.status, now(), (result.detail or "")[:500], result.id, device_id),
    )
    ctx.hub.publish({"type": "command", "device_id": device_id})


# ---------------------------------------------------------------------------
# Presentation helpers
# ---------------------------------------------------------------------------


def evaluate_posture(status: dict[str, Any] | None) -> dict[str, Any]:
    """Security checklist for the phone, in the spirit of an MDM compliance policy."""
    posture = (status or {}).get("posture") or {}
    checks: list[dict[str, str]] = []

    def add(key: str, label: str, ok: Any, help_text: str, warn_only: bool = False) -> None:
        if ok is None:
            state = "unknown"
        else:
            state = "pass" if ok else ("warn" if warn_only else "fail")
        checks.append({"key": key, "label": label, "state": state, "help": help_text})

    def negated(key: str) -> bool | None:
        return None if posture.get(key) is None else not posture.get(key)

    add("screen_lock", "Screen lock set", posture.get("screen_lock"), "Without a PIN anyone can open the phone.")
    add("owner_secret", "Owner pattern set", posture.get("owner_secret"),
        "Without it, anyone who unlocks the phone can switch PhoneHome off.")
    add("bank_guard", "Bank Guard on", posture.get("bank_guard"),
        "Asks for your fingerprint, face or owner pattern before banking apps open.", warn_only=True)
    biometric_key = posture.get("biometric_key")
    if biometric_key == "changed":
        add("biometric_key", "Fingerprints unchanged since setup", False,
            "A fingerprint or face was added or removed. Owner checks use the pattern until you confirm it in the app.")
    elif biometric_key == "ready":
        add("biometric_key", "Fingerprints unchanged since setup", True,
            "Fingerprint checks are tied to the security chip. A new fingerprint would switch them off and alert you.")
    elif biometric_key is not None and posture.get("biometrics_enrolled"):
        add("biometric_key", "Fingerprints unchanged since setup", False,
            "Fingerprint checks are off, so a newly added fingerprint can't be spotted. Switch them on in the app.",
            warn_only=True)
    add("encrypted", "Storage encrypted", posture.get("encrypted"), "Encryption protects data if the phone is taken apart.")

    patch_ok: bool | None = None
    patch_help = "Install the latest Android security update."
    patch = posture.get("patch")
    if isinstance(patch, str):
        try:
            age = (dt.date.today() - dt.date.fromisoformat(patch)).days
            patch_ok = age <= 90
            patch_help = f"Security patch {patch} ({age} days old)."
        except ValueError:
            pass
    add("patch", "Security patch under 90 days", patch_ok, patch_help)
    add("adb", "USB debugging off", negated("adb"), "USB debugging lets someone pull data with a cable.")
    add("dev_options", "Developer options off", negated("dev_options"), "Turn off developer options when not needed.", warn_only=True)

    level = posture.get("key_level")
    add("key", "Device key in secure hardware", None if level is None else level in ("strongbox", "tee"),
        f"Signing key stored in: {level or 'unknown'}.")
    add("bg_location", "Location allowed all the time", posture.get("bg_location"), "Needed to report location from the background.")
    add("admin", "Device admin active", posture.get("admin"), "Needed for remote lock and wrong-PIN alerts.")
    add("battery", "Battery optimisation off", posture.get("battery_opt_exempt"), "Stops Android from pausing PhoneHome.", warn_only=True)
    add("usage", "Usage access granted", posture.get("usage_access"), "Lets App Shield spot protected apps in Lost Mode.", warn_only=True)
    add("notifications", "Notifications allowed", posture.get("notifications"), "Needed for the protection notice and alarms.", warn_only=True)

    passed = sum(1 for check in checks if check["state"] == "pass")
    return {"checks": checks, "passed": passed, "total": len(checks)}


def device_summary(row: sqlite3.Row) -> dict[str, Any]:
    status = json.loads(row["status_json"]) if row["status_json"] else {}
    posture = evaluate_posture(status)
    location = None
    if row["last_lat"] is not None:
        location = {"lat": row["last_lat"], "lon": row["last_lon"], "accuracy": row["last_accuracy"], "ts": row["last_fix_at"]}
    return {
        "id": row["id"], "name": row["name"], "model": row["model"], "os_version": row["os_version"],
        "app_version": row["app_version"], "key_level": row["key_level"], "paired_at": row["paired_at"],
        "last_seen": row["last_seen"], "online": bool(row["online"]), "mode": row["mode"],
        "lost": {"message": row["lost_message"], "contact": row["lost_contact"], "siren": bool(row["lost_siren"]), "since": row["lost_since"]},
        "location": location,
        "battery": status.get("battery"), "network": status.get("network"), "sim": status.get("sim"),
        "screen": status.get("screen"),
        "posture": {"passed": posture["passed"], "total": posture["total"]},
    }


# ---------------------------------------------------------------------------
# Background monitor
# ---------------------------------------------------------------------------


def monitor_once(ctx: Context, t: int | None = None) -> None:
    t = t or now()
    cfg = get_settings(ctx)
    offline_after = max(60, setting_int(cfg, "offline_minutes") * 60)

    for d in ctx.db.all("SELECT * FROM devices WHERE revoked = 0 AND online = 1"):
        limit = min(offline_after, LOST_OFFLINE_LIMIT) if d["mode"] == "lost" else offline_after
        if d["last_seen"] and t - d["last_seen"] > limit:
            ctx.db.run("UPDATE devices SET online = 0 WHERE id = ?", (d["id"],))
            raise_alert(
                ctx, d, "critical" if d["mode"] == "lost" else "warning", "offline", "Phone went offline",
                f"No contact for {human_duration(t - d['last_seen'])}. It may be switched off, in airplane mode"
                " or out of signal. Its last known location is on the map.",
                d["last_lat"], d["last_lon"],
            )
            ctx.hub.publish({"type": "device", "device_id": d["id"]})

    retention = max(1, setting_int(cfg, "retention_days")) * 86_400
    ssf.purge(ctx, retention)
    expired_photos = ctx.db.all("SELECT id, file FROM photos WHERE ts < ?", (t - retention,))
    for photo in expired_photos:
        try:
            (photos_dir(ctx) / photo["file"]).unlink()
        except FileNotFoundError:
            pass
        ctx.db.run("UPDATE alerts SET photo_id = NULL WHERE photo_id = ?", (photo["id"],))
        ctx.db.run("DELETE FROM photos WHERE id = ?", (photo["id"],))
    with ctx.db.tx() as c:
        c.execute("DELETE FROM nonces WHERE ts < ?", (t - 2 * MAX_CLOCK_SKEW - 60,))
        c.execute("DELETE FROM sessions WHERE expires_at < ?", (t,))
        c.execute("DELETE FROM pairing_codes WHERE expires_at < ?", (t - 3_600,))
        c.execute("UPDATE commands SET status = 'expired' WHERE status IN ('pending', 'delivered') AND created_at < ?", (t - 86_400,))
        c.execute("DELETE FROM locations WHERE ts < ?", (t - retention,))
        c.execute("DELETE FROM events WHERE ts < ?", (t - retention,))
        c.execute("DELETE FROM alerts WHERE ts < ?", (t - 180 * 86_400,))
        c.execute("DELETE FROM audit WHERE ts < ?", (t - 365 * 86_400,))
    for limiter in (ctx.login_ip, ctx.login_global, ctx.setup_ip, ctx.pair_ip, ctx.device_rate, ctx.photo_rate, ctx.token_ip):
        limiter.cleanup()


async def monitor_loop(ctx: Context) -> None:
    while True:
        try:
            monitor_once(ctx)
            await ssf.deliver_due(ctx)  # retries for theft signals that couldn't be delivered yet
        except Exception:  # keep monitoring even if one pass fails
            log.exception("monitor pass failed")
        await asyncio.sleep(ctx.settings.monitor_interval)
