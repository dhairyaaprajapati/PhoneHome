"""Theft Signal Network: what PhoneHome tells your linked services, and when.

The phone is not the prize, your accounts are. So the moment there is evidence of theft, PhoneHome
raises a *risk level* for you and broadcasts standard CAEP events to every linked service over the
Shared Signals Framework (see ssf.py), plus direct actions for services that don't speak it yet
(see adapters.py). Once services stop trusting the phone, a thief who knows the PIN gets nothing.

Levels (a graduated response, like an incident severity):

* medium, "phone missing or suspicious": Lost Mode switched on, a SIM swap, a fingerprint added.
  Sends risk-level-change MEDIUM, so services can ask for extra checks and pause text-message resets.
* high, "phone stolen": a failed Bank Guard check, an unlock during Lost Mode, a blocked app in Lost
  Mode, or you pressing "Report stolen". Sends session-revoked, credential-change (stop trusting texts
  to this phone), device-compliance-change (not compliant) and risk-level-change HIGH, and runs the
  adapters (freeze cards, sign out everywhere).
* back to low: only when you say so ("I've got it back"). Sends risk-level-change LOW and
  device-compliance-change compliant. Money controls such as frozen cards stay as they are on purpose:
  signals may tighten security automatically, but loosening it needs a person.
"""

from __future__ import annotations

import json
import sqlite3
import time
import uuid
from typing import TYPE_CHECKING, Any

from . import ssf
from .security import now

if TYPE_CHECKING:
    from .context import Context

LEVELS = {"low": 0, "medium": 1, "high": 2}
SHORT_EVENT_NAMES = {
    ssf.SESSION_REVOKED: "Sessions revoked",
    ssf.CREDENTIAL_CHANGE: "Texts to the phone untrusted",
    ssf.DEVICE_COMPLIANCE_CHANGE: "Phone marked not compliant",
    ssf.RISK_LEVEL_CHANGE: "Risk level",
    ssf.VERIFICATION: "Verification",
    ssf.STREAM_UPDATED: "Stream updated",
}


def _flag(ctx: Context, key: str, default: str = "1") -> bool:
    row = ctx.db.one("SELECT value FROM settings WHERE key = ?", (key,))
    return (row["value"] if row else default) == "1"


def open_incident(ctx: Context, device_id: str | None) -> sqlite3.Row | None:
    return ctx.db.one(
        "SELECT * FROM incidents WHERE closed_at IS NULL AND device_id IS ? ORDER BY id DESC LIMIT 1", (device_id,)
    )


def escalate(
    ctx: Context, device: sqlite3.Row, level: str, trigger: str, reason: str, *,
    initiating_entity: str = "policy", detected_at: float | None = None,
) -> sqlite3.Row | None:
    """Raise this phone's risk level (never lowers it) and broadcast the matching signals."""
    if not _flag(ctx, "signals_enabled"):
        return None
    if level == "high" and initiating_entity == "policy" and not _flag(ctx, "signals_auto_high"):
        level = "medium"  # the owner chose to confirm thefts by hand; automatic evidence only raises a warning
    incident = open_incident(ctx, device["id"])
    previous = incident["level"] if incident else "low"
    if LEVELS[level] <= LEVELS[previous]:
        return incident
    t = time.time()
    detected = min(detected_at or t, t)
    if incident is None:
        cursor = ctx.db.run(
            "INSERT INTO incidents (uid, device_id, level, trigger, reason, detected_at, opened_at, escalated_at)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (uuid.uuid4().hex, device["id"], level, trigger, reason, detected, t, t),
        )
        incident_id = int(cursor.lastrowid or 0)
    else:
        incident_id = incident["id"]
        ctx.db.run(
            "UPDATE incidents SET level = ?, trigger = ?, reason = ?, detected_at = ?, escalated_at = ?, contained_at = NULL WHERE id = ?",
            (level, trigger, reason, detected, t, incident_id),
        )
    row = ctx.db.one("SELECT * FROM incidents WHERE id = ?", (incident_id,))
    assert row is not None  # nosec B101 - just written
    count = _broadcast(ctx, row, device, previous, level, initiating_entity)
    ctx.db.run(
        "INSERT INTO audit (ts, actor, action, detail) VALUES (?, ?, ?, ?)",
        (now(), "owner" if initiating_entity == "user" else "system", f"signals_{level}", f"{trigger}: {count} signal(s) queued"[:500]),
    )
    ssf.schedule_delivery(ctx)
    check_contained(ctx, incident_id)  # nothing linked yet? then it's trivially "contained"
    ctx.hub.publish({"type": "signals"})
    return row


def restore_trust(ctx: Context, device: sqlite3.Row, actor: str = "owner") -> sqlite3.Row | None:
    """The owner has the phone back: close the incident and tell services the risk is gone."""
    incident = open_incident(ctx, device["id"])
    if incident is None:
        return None
    ctx.db.run("UPDATE incidents SET closed_at = ?, closed_by = ? WHERE id = ?", (time.time(), actor, incident["id"]))
    row = ctx.db.one("SELECT * FROM incidents WHERE id = ?", (incident["id"],))
    assert row is not None  # nosec B101 - just written
    _broadcast(ctx, row, device, incident["level"], "low", "user")
    ctx.db.run("INSERT INTO audit (ts, actor, action, detail) VALUES (?, ?, ?, ?)",
               (now(), actor, "signals_restored", f"trust restored for {device['name']}"[:500]))
    ssf.schedule_delivery(ctx)
    ctx.hub.publish({"type": "signals"})
    return row


def _events_for(incident: sqlite3.Row, device: sqlite3.Row, previous: str, level: str, initiating_entity: str) -> list[tuple[str, dict[str, Any]]]:
    name = device["name"] or "your phone"
    stamp = {"event_timestamp": now(), "initiating_entity": initiating_entity}
    if level == "low":
        common = {**stamp, "reason_admin": {"en": f"PhoneHome: the owner recovered '{name}'"},
                  "reason_user": {"en": "You confirmed you have your phone back."}}
        events: list[tuple[str, dict[str, Any]]] = [(ssf.RISK_LEVEL_CHANGE, {
            **common, "principal": "USER", "current_level": "LOW", "previous_level": previous.upper(), "risk_reason": "device-recovered"})]
        if previous == "high":
            events.append((ssf.DEVICE_COMPLIANCE_CHANGE, {**common, "previous_status": "not-compliant", "current_status": "compliant"}))
        return events

    common = {**stamp, "reason_admin": {"en": f"PhoneHome: {incident['reason']} on '{name}'"}}
    if level == "medium":
        common["reason_user"] = {"en": "Your phone may be missing, so extra checks are on for a while."}
        return [(ssf.RISK_LEVEL_CHANGE, {
            **common, "principal": "USER", "current_level": "MEDIUM", "previous_level": previous.upper(), "risk_reason": "device-missing"})]

    common["reason_user"] = {"en": "Your phone was reported stolen, so you were signed out to keep your account safe."}
    return [
        (ssf.SESSION_REVOKED, dict(common)),
        (ssf.CREDENTIAL_CHANGE, {**common, "credential_type": "phone-sms", "change_type": "revoke",
                                 "friendly_name": f"Text messages to {name}"}),
        (ssf.DEVICE_COMPLIANCE_CHANGE, {**common, "previous_status": "compliant", "current_status": "not-compliant"}),
        (ssf.RISK_LEVEL_CHANGE, {**common, "principal": "USER", "current_level": "HIGH", "previous_level": previous.upper(),
                                 "risk_reason": "device-reported-stolen"}),
    ]


def _broadcast(ctx: Context, incident: sqlite3.Row, device: sqlite3.Row, previous: str, level: str, initiating_entity: str) -> int:
    events = _events_for(incident, device, previous, level, initiating_entity)
    streams = ctx.db.all(
        "SELECT s.*, c.name AS client_name, c.subject_email, c.pairwise_sub FROM ssf_streams s"
        " JOIN ssf_clients c ON c.client_id = s.client_id WHERE c.revoked = 0 AND s.status != 'disabled' ORDER BY s.created_at"
    )
    count = 0
    for stream in streams:
        subject = ssf.subject_for(stream, stream["iss"])
        for event_type, body in events:
            if ssf.enqueue(ctx, stream, event_type, body, subject, target=stream["client_name"],
                           txn=incident["uid"], incident_id=incident["id"]):
                count += 1
    if level == "high":
        from . import adapters  # local import: adapters uses this module's helpers

        count += adapters.queue_actions(ctx, incident["id"])
    return count


def check_contained(ctx: Context, incident_id: int) -> None:
    """Once every signal for the current level is delivered (or has finally failed), record the time to contain."""
    incident = ctx.db.one("SELECT * FROM incidents WHERE id = ?", (incident_id,))
    if incident is None or incident["closed_at"] is not None or incident["contained_at"] is not None:
        return
    since = incident["escalated_at"] or incident["opened_at"]
    rows = ctx.db.all(
        "SELECT target, status, done_at FROM signal_deliveries WHERE incident_id = ? AND created_at >= ? - 0.001",
        (incident_id, since),
    )
    if any(r["status"] in ssf.PENDING_STATES for r in rows):
        return
    finished = [r["done_at"] for r in rows if r["done_at"]]
    contained_at = max(finished) if finished else time.time()
    ctx.db.run("UPDATE incidents SET contained_at = ? WHERE id = ?", (contained_at, incident_id))
    if not rows:
        return  # nothing linked: no alert, the dashboard explains how to link services
    ok_targets = {r["target"] for r in rows if r["status"] in ("delivered", "acked")}
    failed_targets = {r["target"] for r in rows if r["status"] == "failed"} - ok_targets
    all_targets = ok_targets | failed_targets
    seconds = contained_at - since
    device = ctx.db.one("SELECT * FROM devices WHERE id = ?", (incident["device_id"],))
    from . import services  # local import: services imports this module

    level_words = "Theft signals" if incident["level"] == "high" else "Warning signals"
    took = f"{max(1, round(seconds * 1000))} ms" if seconds < 1 else f"{seconds:.1f} s"
    if failed_targets:
        services.raise_alert(
            ctx, device, "warning", "signals", f"{level_words}: {len(ok_targets)} of {len(all_targets)} services reached",
            f"Not reached: {', '.join(sorted(failed_targets))}. Check them in Theft signals.",
        )
    else:
        services.raise_alert(
            ctx, device, "info", "signals", f"{level_words} delivered to {len(ok_targets)} service{'s' if len(ok_targets) != 1 else ''} in {took}",
            ", ".join(sorted(ok_targets)) + " stopped trusting the phone." if incident["level"] == "high" else ", ".join(sorted(ok_targets)) + " now ask for extra checks.",
        )


# ---------------------------------------------------------------------------
# Dashboard view
# ---------------------------------------------------------------------------


def incident_view(ctx: Context, incident: sqlite3.Row) -> dict[str, Any]:
    deliveries = ctx.db.all(
        "SELECT target, kind, event_type, status, attempts, created_at, done_at, detail FROM signal_deliveries"
        " WHERE incident_id = ? ORDER BY id", (incident["id"],),
    )
    since = incident["escalated_at"] or incident["opened_at"]
    device = ctx.db.one("SELECT name FROM devices WHERE id = ?", (incident["device_id"],))
    contained = incident["contained_at"]
    return {
        "id": incident["id"], "uid": incident["uid"], "device_id": incident["device_id"],
        "device_name": device["name"] if device else None, "level": incident["level"], "trigger": incident["trigger"],
        "reason": incident["reason"], "detected_at": incident["detected_at"], "opened_at": incident["opened_at"],
        "escalated_at": incident["escalated_at"], "contained_at": contained, "closed_at": incident["closed_at"],
        "closed_by": incident["closed_by"],
        "seconds_to_contain": round(contained - since, 3) if contained else None,
        "deliveries": [{
            "target": d["target"], "kind": d["kind"],
            "event": SHORT_EVENT_NAMES.get(d["event_type"], d["event_type"]), "event_type": d["event_type"],
            "status": d["status"], "attempts": d["attempts"], "detail": d["detail"],
            "seconds": round(d["done_at"] - d["created_at"], 3) if d["done_at"] else None,
        } for d in deliveries],
    }


def service_view(ctx: Context, client: sqlite3.Row) -> dict[str, Any]:
    stream = ctx.db.one("SELECT * FROM ssf_streams WHERE client_id = ?", (client["client_id"],))
    last = None
    stream_view = None
    if stream is not None:
        requested = json.loads(stream["events_requested"])
        stream_view = {
            "stream_id": stream["stream_id"], "method": "push" if stream["delivery_method"] == ssf.PUSH else "poll",
            "endpoint": stream["endpoint_url"] if stream["delivery_method"] == ssf.PUSH else None,
            "status": stream["status"], "verified_at": stream["verified_at"],
            "events": [SHORT_EVENT_NAMES[e] for e in ssf.events_delivered(requested)],
            "created_at": stream["created_at"],
        }
        row = ctx.db.one(
            "SELECT status, done_at, detail, event_type FROM signal_deliveries WHERE stream_id = ? ORDER BY id DESC LIMIT 1",
            (stream["stream_id"],),
        )
        if row is not None:
            last = {"status": row["status"], "at": row["done_at"], "detail": row["detail"],
                    "event": SHORT_EVENT_NAMES.get(row["event_type"], row["event_type"])}
    return {
        "client_id": client["client_id"], "name": client["name"], "created_at": client["created_at"],
        "subject": client["subject_email"] or "Private ID (pairwise)", "stream": stream_view, "last_delivery": last,
    }
