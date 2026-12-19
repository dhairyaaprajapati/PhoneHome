"""Cryptography and abuse protection, kept in one place so it is easy to review and test.

* Argon2id password hashing, with a dummy hash so unknown usernames take as long as wrong passwords
* Opaque session tokens: only their SHA-256 is stored
* Sliding-window rate limiting
* ECDSA P-256 signatures: devices sign every request, the server signs every response
* RFC 6238 TOTP for the owner's second factor
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import os
import re
import secrets
import struct
import threading
import time
from collections import deque
from pathlib import Path
from urllib.parse import quote

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------


def now() -> int:
    return int(time.time())


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def new_token(nbytes: int = 32) -> str:
    return secrets.token_urlsafe(nbytes)


def hash_token(token: str) -> str:
    """Session tokens and pairing codes are stored as digests, so a database leak hands out nothing usable."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def constant_time_equals(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


# ---------------------------------------------------------------------------
# Passwords
# ---------------------------------------------------------------------------

_COMMON_PASSWORDS = {
    "password12", "password123", "password1!", "1234567890", "12345678910", "qwertyuiop", "qwerty1234",
    "iloveyou12", "letmein123", "welcome123", "adminadmin", "administrator", "phonehome1", "phonehome123",
    "changeme123", "football12", "baseball12", "1q2w3e4r5t", "abc1234567", "passw0rd12", "trustno1234",
}


def password_problem(username: str, password: str) -> str | None:
    """Return a human-readable reason a password is unacceptable, or None if it is fine."""
    if len(password) < 10:
        return "Use at least 10 characters."
    if len(password) > 200:
        return "That password is too long (200 characters max)."
    lowered = password.lower()
    if lowered in _COMMON_PASSWORDS or lowered == username.lower() or len(set(password)) < 4:
        return "That password is too easy to guess. Try a short phrase of random words."
    return None


class Passwords:
    def __init__(self, time_cost: int, memory_kib: int, parallelism: int) -> None:
        self._hasher = PasswordHasher(time_cost=time_cost, memory_cost=memory_kib, parallelism=parallelism)
        # Verifying against this when the username is wrong keeps response times identical,
        # so the login form can't be used to discover the username.
        self._dummy_hash = self._hasher.hash(secrets.token_hex(16))

    def hash(self, password: str) -> str:
        return self._hasher.hash(password)

    def verify(self, stored_hash: str | None, password: str) -> bool:
        try:
            ok = self._hasher.verify(stored_hash or self._dummy_hash, password)
        except (VerificationError, InvalidHashError):
            return False
        return bool(ok) and stored_hash is not None

    def needs_rehash(self, stored_hash: str) -> bool:
        return self._hasher.check_needs_rehash(stored_hash)


def new_pairing_code() -> str:
    return f"{secrets.randbelow(1_000_000):06d}"


# ---------------------------------------------------------------------------
# Rate limiting
# ---------------------------------------------------------------------------


class RateLimiter:
    """Sliding-window counter per key (an IP address, a device id, ...)."""

    def __init__(self, limit: int, window_seconds: float) -> None:
        self.limit = limit
        self.window = window_seconds
        self._hits: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def _recent(self, key: str, t: float) -> deque[float]:
        q = self._hits.setdefault(key, deque())
        while q and t - q[0] > self.window:
            q.popleft()
        return q

    def allow(self, key: str) -> bool:
        """Record an attempt. Returns False (and records nothing) once the key is over its limit."""
        t = time.monotonic()
        with self._lock:
            q = self._recent(key, t)
            if len(q) >= self.limit:
                return False
            q.append(t)
            return True

    def add(self, key: str) -> None:
        """Record a failure without checking the limit."""
        with self._lock:
            self._recent(key, time.monotonic()).append(time.monotonic())

    def is_blocked(self, key: str) -> bool:
        with self._lock:
            return len(self._recent(key, time.monotonic())) >= self.limit

    def retry_after(self, key: str) -> int:
        t = time.monotonic()
        with self._lock:
            q = self._recent(key, t)
            if len(q) < self.limit:
                return 0
            return max(1, int(self.window - (t - q[0])) + 1)

    def reset(self, key: str) -> None:
        with self._lock:
            self._hits.pop(key, None)

    def cleanup(self) -> None:
        t = time.monotonic()
        with self._lock:
            for key in list(self._hits):
                if not self._recent(key, t):
                    del self._hits[key]


# ---------------------------------------------------------------------------
# Message signing (see docs/PROTOCOL.md)
# ---------------------------------------------------------------------------

REQUEST_PREFIX = "PH1-REQ"
RESPONSE_PREFIX = "PH1-RES"
MAX_CLOCK_SKEW = 300  # seconds
DEVICE_ID_RE = re.compile(r"[a-f0-9]{24}")
NONCE_RE = re.compile(r"[a-f0-9]{32}")


def canonical_request(method: str, path: str, device_id: str, timestamp: int, nonce: str, body: bytes) -> bytes:
    return "\n".join(
        [REQUEST_PREFIX, method.upper(), path, device_id, str(timestamp), nonce, sha256_hex(body)]
    ).encode("utf-8")


def canonical_response(device_id: str, nonce: str, body: bytes) -> bytes:
    # Binding the response to the request's nonce means an old response can't be replayed to the phone.
    return "\n".join([RESPONSE_PREFIX, device_id, nonce, sha256_hex(body)]).encode("utf-8")


def load_public_key(spki_b64: str) -> ec.EllipticCurvePublicKey:
    try:
        key = serialization.load_der_public_key(base64.b64decode(spki_b64, validate=True))
    except (ValueError, binascii.Error) as exc:
        raise ValueError("not a valid base64 SubjectPublicKeyInfo") from exc
    if not isinstance(key, ec.EllipticCurvePublicKey) or key.curve.name != "secp256r1":
        raise ValueError("key must be EC P-256")
    return key


def verify_signature(public_key: ec.EllipticCurvePublicKey, signature_b64: str, message: bytes) -> bool:
    try:
        public_key.verify(base64.b64decode(signature_b64, validate=True), message, ec.ECDSA(hashes.SHA256()))
    except (InvalidSignature, ValueError, binascii.Error):
        return False
    return True


def key_fingerprint(spki_b64: str) -> str:
    """Short, human-comparable fingerprint shown on both the dashboard and the phone."""
    digest = hashlib.sha256(base64.b64decode(spki_b64)).hexdigest()[:32].upper()
    return " ".join(digest[i : i + 4] for i in range(0, 32, 4))


def write_private_file(path: Path, data: bytes) -> None:
    """Create a file readable only by the current user (0600 on Unix)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(data)


class ServerKey:
    """The server's ECDSA P-256 key. Phones pin the public half at pairing and verify every response with it."""

    def __init__(self, path: Path) -> None:
        if path.exists():
            key = serialization.load_pem_private_key(path.read_bytes(), password=None)
            if not isinstance(key, ec.EllipticCurvePrivateKey):
                raise ValueError(f"{path} is not an EC private key")
        else:
            key = ec.generate_private_key(ec.SECP256R1())
            pem = key.private_bytes(
                serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
            )
            write_private_file(path, pem)
        self._key = key
        spki = key.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        self.public_b64 = base64.b64encode(spki).decode("ascii")
        self.fingerprint = key_fingerprint(self.public_b64)

    def sign(self, message: bytes) -> str:
        return base64.b64encode(self._key.sign(message, ec.ECDSA(hashes.SHA256()))).decode("ascii")


# ---------------------------------------------------------------------------
# TOTP (RFC 6238): 30-second steps, 6 digits, HMAC-SHA1 as every authenticator app expects
# ---------------------------------------------------------------------------


def totp_new_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def _totp_key(secret: str) -> bytes:
    cleaned = secret.strip().replace(" ", "").upper()
    return base64.b32decode(cleaned + "=" * (-len(cleaned) % 8))


def totp_at(secret: str, step: int) -> str:
    # RFC 6238 specifies HMAC-SHA1; HMAC-SHA1 is still considered secure for this purpose.
    digest = hmac.new(_totp_key(secret), struct.pack(">Q", step), hashlib.sha1).digest()  # nosec B324
    offset = digest[-1] & 0x0F
    value = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return f"{value % 1_000_000:06d}"


def totp_match(secret: str, code: str, last_step: int, at: float | None = None, window: int = 1) -> int | None:
    """Return the matching time step, or None. Steps at or before `last_step` are refused (no code reuse)."""
    code = code.strip().replace(" ", "")
    if len(code) != 6 or not code.isdigit():
        return None
    current = int((time.time() if at is None else at) // 30)
    for step in range(current - window, current + window + 1):
        if step > last_step and hmac.compare_digest(totp_at(secret, step), code):
            return step
    return None


def totp_uri(secret: str, account: str, issuer: str = "PhoneHome") -> str:
    label = quote(f"{issuer}:{account}")
    return f"otpauth://totp/{label}?secret={secret}&issuer={quote(issuer)}&algorithm=SHA1&digits=6&period=30"
