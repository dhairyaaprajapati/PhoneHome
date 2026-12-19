"""SQLite storage.

One connection guarded by a re-entrant lock. That is simple, correct and far more than fast enough
for a personal server that handles a handful of phones.
"""

from __future__ import annotations

import sqlite3
import threading
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator, Sequence

SCHEMA = """
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS owner (
    id              INTEGER PRIMARY KEY CHECK (id = 1),
    username        TEXT    NOT NULL,
    password_hash   TEXT    NOT NULL,
    totp_secret     TEXT,
    totp_pending    TEXT,
    totp_last_step  INTEGER NOT NULL DEFAULT 0,
    created_at      INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
    token_hash  TEXT PRIMARY KEY,          -- SHA-256 of the cookie value, never the value itself
    csrf_token  TEXT    NOT NULL,
    created_at  INTEGER NOT NULL,
    expires_at  INTEGER NOT NULL,
    ip          TEXT,
    user_agent  TEXT
);

CREATE TABLE IF NOT EXISTS devices (
    id               TEXT PRIMARY KEY,
    name             TEXT    NOT NULL,
    model            TEXT,
    os_version       TEXT,
    app_version      TEXT,
    public_key       TEXT    NOT NULL,     -- EC P-256 SubjectPublicKeyInfo, base64; the private half never leaves the phone
    key_level        TEXT,
    paired_at        INTEGER NOT NULL,
    last_seen        INTEGER,
    last_ip          TEXT,
    online           INTEGER NOT NULL DEFAULT 0,
    mode             TEXT    NOT NULL DEFAULT 'normal',
    lost_message     TEXT,
    lost_contact     TEXT,
    lost_siren       INTEGER NOT NULL DEFAULT 0,
    lost_since       INTEGER,
    status_json      TEXT,
    last_lat         REAL,
    last_lon         REAL,
    last_accuracy    REAL,
    last_fix_at      INTEGER,
    sim_operator     TEXT,
    sim_state        TEXT,
    low_batt_alerted INTEGER NOT NULL DEFAULT 0,
    revoked          INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS pairing_codes (
    code_hash   TEXT PRIMARY KEY,
    created_at  INTEGER NOT NULL,
    expires_at  INTEGER NOT NULL,
    used_at     INTEGER
);

CREATE TABLE IF NOT EXISTS locations (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id  TEXT    NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    ts         INTEGER NOT NULL,
    lat        REAL    NOT NULL,
    lon        REAL    NOT NULL,
    accuracy   REAL,
    altitude   REAL,
    speed      REAL,
    bearing    REAL,
    provider   TEXT,
    source     TEXT    NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_locations_device_ts ON locations (device_id, ts);

CREATE TABLE IF NOT EXISTS commands (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id     TEXT    NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    type          TEXT    NOT NULL,
    params_json   TEXT    NOT NULL DEFAULT '{}',
    status        TEXT    NOT NULL DEFAULT 'pending',   -- pending | delivered | done | failed | expired
    attempts      INTEGER NOT NULL DEFAULT 0,
    created_at    INTEGER NOT NULL,
    delivered_at  INTEGER,
    completed_at  INTEGER,
    detail        TEXT
);
CREATE INDEX IF NOT EXISTS idx_commands_device_status ON commands (device_id, status);

CREATE TABLE IF NOT EXISTS events (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id    TEXT    NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    event_uid    TEXT    NOT NULL,
    type         TEXT    NOT NULL,
    ts           INTEGER NOT NULL,
    received_at  INTEGER NOT NULL,
    data_json    TEXT    NOT NULL DEFAULT '{}',
    UNIQUE (device_id, event_uid)            -- makes event delivery idempotent
);
CREATE INDEX IF NOT EXISTS idx_events_device_ts ON events (device_id, ts);

CREATE TABLE IF NOT EXISTS alerts (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id     TEXT REFERENCES devices(id) ON DELETE CASCADE,
    ts            INTEGER NOT NULL,
    severity      TEXT    NOT NULL,          -- info | warning | critical
    kind          TEXT    NOT NULL,
    title         TEXT    NOT NULL,
    body          TEXT    NOT NULL DEFAULT '',
    lat           REAL,
    lon           REAL,
    acknowledged  INTEGER NOT NULL DEFAULT 0,
    event_uid     TEXT,                      -- the phone event that caused it, if any
    photo_id      INTEGER                    -- intruder photo attached to it, if any
);
CREATE INDEX IF NOT EXISTS idx_alerts_ts ON alerts (ts);

CREATE TABLE IF NOT EXISTS photos (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id  TEXT    NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    event_uid  TEXT    NOT NULL,
    ts         INTEGER NOT NULL,
    file       TEXT    NOT NULL,             -- file name inside data/photos/, never a path from the request
    size       INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS audit (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    ts          INTEGER NOT NULL,
    actor       TEXT    NOT NULL,
    action      TEXT    NOT NULL,
    detail      TEXT    NOT NULL DEFAULT '',
    ip          TEXT,
    user_agent  TEXT
);

CREATE TABLE IF NOT EXISTS nonces (
    device_id  TEXT    NOT NULL,
    nonce      TEXT    NOT NULL,
    ts         INTEGER NOT NULL,
    PRIMARY KEY (device_id, nonce)           -- a reused nonce is a replayed request
);

CREATE TABLE IF NOT EXISTS settings (
    key    TEXT PRIMARY KEY,
    value  TEXT NOT NULL
);

-- Theft Signal Network: PhoneHome as an OpenID Shared Signals (SSF 1.0) transmitter --------------

CREATE TABLE IF NOT EXISTS ssf_clients (
    client_id      TEXT PRIMARY KEY,         -- a linked service (an SSF receiver)
    secret_hash    TEXT    NOT NULL,         -- SHA-256 of a 256-bit random secret, never the secret
    name           TEXT    NOT NULL,
    subject_email  TEXT,                     -- how that service knows you; empty means a pairwise iss_sub
    pairwise_sub   TEXT    NOT NULL,         -- different for every service, so they can't correlate you
    created_at     INTEGER NOT NULL,
    revoked        INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS ssf_tokens (
    token_hash  TEXT PRIMARY KEY,
    client_id   TEXT    NOT NULL REFERENCES ssf_clients(client_id) ON DELETE CASCADE,
    scope       TEXT    NOT NULL,
    expires_at  INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS ssf_streams (
    stream_id        TEXT PRIMARY KEY,
    client_id        TEXT    NOT NULL UNIQUE REFERENCES ssf_clients(client_id) ON DELETE CASCADE,
    iss              TEXT    NOT NULL,
    aud              TEXT    NOT NULL,
    delivery_method  TEXT    NOT NULL,       -- urn:ietf:rfc:8935 (push) | urn:ietf:rfc:8936 (poll)
    endpoint_url     TEXT    NOT NULL,
    auth_header      TEXT,                   -- sent with every push; supplied by the receiver
    events_requested TEXT    NOT NULL DEFAULT '[]',
    description      TEXT,
    status           TEXT    NOT NULL DEFAULT 'enabled',   -- enabled | paused | disabled
    status_reason    TEXT,
    created_at       INTEGER NOT NULL,
    updated_at       INTEGER NOT NULL,
    verified_at      REAL,
    last_verify_request REAL
);

CREATE TABLE IF NOT EXISTS incidents (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    uid          TEXT    NOT NULL UNIQUE,    -- the SET "txn": ties together every signal for one theft
    device_id    TEXT REFERENCES devices(id) ON DELETE SET NULL,
    level        TEXT    NOT NULL,           -- medium (missing / suspicious) | high (stolen)
    trigger      TEXT    NOT NULL,
    reason       TEXT    NOT NULL DEFAULT '',
    detected_at  REAL    NOT NULL,           -- when the phone noticed (its event time)
    opened_at    REAL    NOT NULL,           -- when the server raised the level
    escalated_at REAL,
    contained_at REAL,                       -- every signal for the current level delivered
    closed_at    REAL,
    closed_by    TEXT
);
CREATE INDEX IF NOT EXISTS idx_incidents_device ON incidents (device_id, closed_at);

CREATE TABLE IF NOT EXISTS signal_deliveries (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id   INTEGER REFERENCES incidents(id) ON DELETE CASCADE,
    stream_id     TEXT,                      -- NULL for adapter actions
    target        TEXT    NOT NULL,          -- service name shown on the dashboard
    kind          TEXT    NOT NULL,          -- set | adapter
    event_type    TEXT    NOT NULL,          -- CAEP event URI, or the adapter action
    jti           TEXT UNIQUE,
    payload       TEXT,                      -- the signed SET (compact JWS)
    status        TEXT    NOT NULL,          -- pending | held | sent | delivered | acked | failed | dropped
    attempts      INTEGER NOT NULL DEFAULT 0,
    created_at    REAL    NOT NULL,
    next_attempt  REAL    NOT NULL,
    done_at       REAL,
    detail        TEXT
);
CREATE INDEX IF NOT EXISTS idx_deliveries_status ON signal_deliveries (status, next_attempt);
CREATE INDEX IF NOT EXISTS idx_deliveries_incident ON signal_deliveries (incident_id);

CREATE TABLE IF NOT EXISTS adapters (
    name         TEXT PRIMARY KEY,           -- starling | keycloak | msgraph
    enabled      INTEGER NOT NULL DEFAULT 0,
    config_json  TEXT    NOT NULL DEFAULT '{}',   -- includes secrets: never sent back to the browser
    updated_at   INTEGER NOT NULL
);
"""


class Database:
    def __init__(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(path), check_same_thread=False, isolation_level=None, timeout=10)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.executescript(SCHEMA)
            self._migrate()

    def _migrate(self) -> None:
        """Bring databases created by older versions up to date (add-only, never destructive)."""
        alert_columns = {row["name"] for row in self._conn.execute("PRAGMA table_info(alerts)")}
        for column, kind in (("event_uid", "TEXT"), ("photo_id", "INTEGER")):
            if column not in alert_columns:
                self._conn.execute(f"ALTER TABLE alerts ADD COLUMN {column} {kind}")  # nosec B608 - fixed names

    @contextmanager
    def tx(self) -> Iterator[sqlite3.Connection]:
        """Run several statements atomically."""
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                yield self._conn
            except BaseException:
                self._conn.execute("ROLLBACK")
                raise
            self._conn.execute("COMMIT")

    def one(self, sql: str, params: Sequence[Any] = ()) -> sqlite3.Row | None:
        with self._lock:
            return self._conn.execute(sql, params).fetchone()

    def all(self, sql: str, params: Sequence[Any] = ()) -> list[sqlite3.Row]:
        with self._lock:
            return self._conn.execute(sql, params).fetchall()

    def run(self, sql: str, params: Sequence[Any] = ()) -> sqlite3.Cursor:
        """Run a single statement (autocommit)."""
        with self._lock:
            return self._conn.execute(sql, params)

    def close(self) -> None:
        with self._lock:
            self._conn.close()
