"""A pretend bank with one customer: just enough to show what a theft signal does to an account."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import secrets
import time
from dataclasses import dataclass, field
from typing import Any

START_BALANCE = 243_118  # pence
START_TRANSACTIONS = [
    {"what": "Pret A Manger, King's Cross", "pence": -685, "ago": 2 * 3600},
    {"what": "TfL travel", "pence": -280, "ago": 5 * 3600},
    {"what": "Salary", "pence": 215_000, "ago": 3 * 86400},
    {"what": "Rent", "pence": -95_000, "ago": 4 * 86400},
]


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


@dataclass
class Customer:
    name: str
    email: str
    password_salt: bytes
    password_hash: bytes
    balance: int = START_BALANCE
    card_last4: str = "4821"
    card_frozen: bool = False
    card_note: str = ""
    sms_trusted: bool = True
    risk: str = "LOW"
    risk_reason: str = ""
    risk_since: float | None = None
    transactions: list[dict[str, Any]] = field(default_factory=list)


@dataclass
class Session:
    email: str
    created: float
    label: str


class Bank:
    def __init__(self, email: str, password: str, name: str = "Dhairya Prajapati") -> None:
        self._email, self._password, self._name = email, password, name
        self.customers: dict[str, Customer] = {}
        self.sessions: dict[str, Session] = {}
        self.revoked: dict[str, str] = {}  # session hash -> why it ended, so the app can say so
        self.listeners: set[asyncio.Queue[str]] = set()
        self.reset()

    def reset(self) -> None:
        salt = secrets.token_bytes(16)
        customer = Customer(self._name, self._email.lower(), salt, self._kdf(self._password, salt))
        now = time.time()
        customer.transactions = [{"what": t["what"], "pence": t["pence"], "at": now - t["ago"]} for t in START_TRANSACTIONS]
        self.customers = {customer.email: customer}
        self.sessions.clear()
        self.revoked.clear()
        self.changed()

    @staticmethod
    def _kdf(password: str, salt: bytes) -> bytes:
        return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 100_000)

    # -- who is this signal about? -------------------------------------------------

    def find_subject(self, sub_id: dict[str, Any]) -> Customer | None:
        if sub_id.get("format") == "email":
            return self.customers.get(str(sub_id.get("email", "")).lower())
        if sub_id.get("format") == "complex" and isinstance(sub_id.get("user"), dict):
            return self.find_subject(sub_id["user"])
        return None  # iss_sub would need the pairwise id stored at linking time; this demo links by email

    # -- customer actions --------------------------------------------------------

    def login(self, email: str, password: str, label: str) -> tuple[str | None, str | None]:
        customer = self.customers.get(email.strip().lower())
        salt = customer.password_salt if customer else b"0" * 16
        ok = hmac.compare_digest(self._kdf(password, salt), customer.password_hash if customer else b"")
        if customer is None or not ok:
            return None, "Wrong email or password."
        if customer.risk == "HIGH":
            return None, "Sign-in is paused: this account's phone was reported stolen. Once you've got it back, confirm it in PhoneHome."
        token = secrets.token_urlsafe(32)
        self.sessions[_hash(token)] = Session(customer.email, time.time(), label)
        self.changed()
        return token, None

    def session(self, token: str | None) -> tuple[Customer | None, str | None]:
        if not token:
            return None, None
        key = _hash(token)
        session = self.sessions.get(key)
        if session is None:
            return None, self.revoked.get(key)
        return self.customers.get(session.email), None

    def logout(self, token: str | None) -> None:
        if token:
            self.sessions.pop(_hash(token), None)
            self.changed()

    def transfer(self, customer: Customer, to: str, pence: int) -> str | None:
        if customer.risk == "MEDIUM":
            return "Extra check needed: your phone may be missing, so new payments must be confirmed on another device you've used before."
        if customer.card_frozen and customer.risk != "LOW":
            return "Payments are paused while your phone is reported stolen."
        if not 1 <= pence <= customer.balance:
            return "That amount isn't available."
        customer.balance -= pence
        customer.transactions.insert(0, {"what": f"To {to[:40]}", "pence": -pence, "at": time.time()})
        self.changed()
        return None

    def sms_reset(self, email: str) -> tuple[bool, str]:
        customer = self.customers.get(email.strip().lower())
        if customer is None:
            return True, "If that account exists, we've texted a code to its phone."  # don't reveal who banks here
        if not customer.sms_trusted or customer.risk != "LOW":
            return False, ("Text-message resets are paused because this account's phone was reported missing or stolen."
                           " A code texted to it could reach a thief.")
        return True, "We've texted a 6-digit code to the phone ending 89."

    def unfreeze_card(self, customer: Customer) -> str | None:
        if customer.risk != "LOW":
            return "The card can be unfrozen once the theft report is closed."
        customer.card_frozen, customer.card_note = False, ""
        self.changed()
        return None

    # -- what theft signals do -----------------------------------------------------

    def revoke_sessions(self, customer: Customer, reason: str) -> int:
        ended = [key for key, s in self.sessions.items() if s.email == customer.email]
        for key in ended:
            del self.sessions[key]
            self.revoked[key] = reason
        self.changed()
        return len(ended)

    def set_sms_trusted(self, customer: Customer, trusted: bool) -> None:
        customer.sms_trusted = trusted
        self.changed()

    def freeze_card(self, customer: Customer, note: str) -> None:
        customer.card_frozen, customer.card_note = True, note
        self.changed()

    def set_risk(self, customer: Customer, level: str, reason: str | None) -> None:
        if level not in ("LOW", "MEDIUM", "HIGH"):
            return
        customer.risk, customer.risk_reason, customer.risk_since = level, reason or "", time.time()
        if level == "LOW":
            customer.sms_trusted = True  # the frozen card is deliberately left for the customer to unfreeze
        self.changed()

    # -- views and live updates ------------------------------------------------------

    def account_view(self, customer: Customer) -> dict[str, Any]:
        return {
            "name": customer.name, "first_name": customer.name.split()[0], "email": customer.email,
            "balance": customer.balance, "card": {"last4": customer.card_last4, "frozen": customer.card_frozen, "note": customer.card_note},
            "risk": {"level": customer.risk, "reason": customer.risk_reason, "since": customer.risk_since},
            "sms_resets": customer.sms_trusted and customer.risk == "LOW",
            "transactions": customer.transactions[:8],
        }

    def desk_view(self) -> dict[str, Any]:
        customer = next(iter(self.customers.values()))
        return {
            "customer": customer.name, "email": customer.email, "risk": customer.risk,
            "card_frozen": customer.card_frozen, "sms_resets": customer.sms_trusted and customer.risk == "LOW",
            "sessions": [{"label": s.label, "since": s.created} for s in self.sessions.values() if s.email == customer.email],
        }

    def changed(self) -> None:
        for queue in list(self.listeners):
            try:
                queue.put_nowait("changed")
            except asyncio.QueueFull:
                pass
