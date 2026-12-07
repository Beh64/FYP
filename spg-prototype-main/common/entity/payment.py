"""PAYMENT: the payment, its state and its integrity checksum (tech doc 6.10). Also PAYMENT_EVENT and the refunds
made against the payment.

This class owns every SQL statement on those tables and the rules of the data:

  * the state machine of Figure 5 (`ALLOWED`): a change that Figure 5 does not draw is refused with 409
  * the integrity MAC over `MAC_FIELDS`, checked on every load and rewritten on every save
  * the version number, bumped on every save
  * one PAYMENT_EVENT row per state change

A payment is a plain dict (one row). Methods that name a diagram arrow take `arrow=(figure, step)` and record it
(common/trace.py) when they run. Who audits a state change is the controller's job (PaymentController), as the
diagrams draw it.
"""
from __future__ import annotations

import json
import secrets
import sqlite3
import time
from functools import lru_cache

from common import config, trace
from common.crypto import canonical, hmac_ok, hmac_sha256
from common.entity.audit_event import AuditEvent
from common.errors import fail

MAC_FIELDS = ("id", "merchant_id", "amount_cents", "currency", "state", "card_token", "version")   # integrity MAC (INT-01)

# Figure 5. REQUIRES_ACTION and HELD both end in BLOCKED when refused; a payment nobody finishes is EXPIRED.
ALLOWED = {
    "CREATED": {"PROCESSING", "REQUIRES_ACTION", "HELD", "BLOCKED", "EXPIRED"},
    "REQUIRES_ACTION": {"PROCESSING", "BLOCKED"},
    "HELD": {"PROCESSING", "BLOCKED", "EXPIRED"},
    "PROCESSING": {"SUCCEEDED", "FAILED", "UNKNOWN"},
    "UNKNOWN": {"SUCCEEDED", "FAILED"},
    "SUCCEEDED": {"REFUNDED"},
}

# How long a payment may sit in a state before the sweeper acts on it (tech doc 6.7 and Figure 5).
STATE_SECONDS = {"PROCESSING": config.ACQUIRER_TIMEOUT * 3, "REQUIRES_ACTION": config.STEPUP_MINUTES * 60,
                 "HELD": config.HELD_REVIEW_HOURS * 3600, "UNKNOWN": config.UNKNOWN_AFTER_SECONDS}


@lru_cache
def _integrity_key() -> bytes:
    return config.secret("integrity_key")


class Payment:
    MAC_FIELDS = MAC_FIELDS
    ALLOWED = ALLOWED
    STATE_SECONDS = STATE_SECONDS

    # ---------------------------------------------------------------- integrity checksum
    @staticmethod
    def mac(p: dict) -> str:
        return hmac_sha256(_integrity_key(), canonical({k: p[k] for k in MAC_FIELDS}))

    @staticmethod
    def mac_ok(p) -> bool:
        return hmac_ok(_integrity_key(), canonical({k: p[k] for k in MAC_FIELDS}), p["integrity_mac"])

    @staticmethod
    def card_label(p: dict) -> str | None:
        """'Visa **** 4242': the only form of the card number SPG ever shows."""
        return f"{p['brand']} **** {p['card_last4']}" if p.get("card_last4") else None

    # ---------------------------------------------------------------- create and load
    @staticmethod
    def create(c: sqlite3.Connection, merchant_id: str, order_ref: str, amount_cents: int, payment_methods: list[str],
               idempotency_key: str, return_url: str | None, arrow: tuple[int, int] | None = None) -> dict | None:
        """Insert a new payment in state CREATED with its integrity MAC and the first PAYMENT_EVENT.
        Returns None when this merchant already used the Idempotency-Key (two requests arrived together)."""
        now = time.time()
        p = {"id": "ps_" + secrets.token_hex(6), "merchant_id": merchant_id, "order_ref": order_ref,
             "amount_cents": amount_cents, "currency": "SGD", "payment_methods": json.dumps(payment_methods),
             "method": None, "state": "CREATED", "card_token": None, "card_last4": None, "brand": None,
             "card_fingerprint": None, "guest_email": None, "auth_code": None, "refunded_cents": 0,
             "decline_reason": None, "otp_hash": None, "otp_tries": 0, "idempotency_key": idempotency_key,
             "return_url": return_url, "version": 1, "created_at": now,
             "expires_at": now + config.SESSION_MINUTES * 60, "state_deadline": None, "qr_expires_at": None}
        p["integrity_mac"] = Payment.mac(p)
        try:
            c.execute(f"INSERT INTO payment ({','.join(p)}) VALUES ({','.join('?' * len(p))})", list(p.values()))
        except sqlite3.IntegrityError:
            return None
        c.execute("INSERT INTO payment_event (payment_id, from_state, to_state, at) VALUES (?,?,?,?)",
                  (p["id"], None, "CREATED", now))
        if arrow:
            trace.record(c, p["id"], *arrow)
        return p

    @staticmethod
    def load(c: sqlite3.Connection, pid: str, arrow: tuple[int, int] | None = None, check_mac: bool = True) -> dict:
        """The payment, after its integrity MAC is checked (a changed row is refused and audited as integrity.alert)."""
        row = c.execute("SELECT * FROM payment WHERE id=?", (pid,)).fetchone()
        if not row:
            fail(404, "payment_not_found", "payment not found")
        p = dict(row)
        if check_mac and not Payment.mac_ok(p):
            AuditEvent.append(c, "system", "integrity.alert", {"payment_id": pid})
            c.commit()
            fail(409, "integrity_check_failed", "Payment record failed its integrity check (possible tampering). Action refused.")
        if arrow:
            trace.record(c, pid, *arrow)
        return p

    @staticmethod
    def find(c: sqlite3.Connection, pid: str) -> dict | None:
        """The row as it is, or None. No integrity check: for jobs that only need to know who the payment belongs to."""
        row = c.execute("SELECT * FROM payment WHERE id=?", (pid,)).fetchone()
        return dict(row) if row else None

    @staticmethod
    def find_by_idempotency_key(c: sqlite3.Connection, merchant_id: str, key: str) -> dict | None:
        row = c.execute("SELECT * FROM payment WHERE merchant_id=? AND idempotency_key=?", (merchant_id, key)).fetchone()
        return dict(row) if row else None

    # ---------------------------------------------------------------- saving
    @staticmethod
    def update(c: sqlite3.Connection, p: dict, arrow: tuple[int, int] | None = None, **fields) -> dict:
        """Write fields without a state change: new version, new MAC."""
        return Payment.set_state(c, p, None, arrow=arrow, **fields)

    @staticmethod
    def set_state(c: sqlite3.Connection, p: dict, state: str | None, actor: str = "system",
                  arrow: tuple[int, int] | None = None, **fields) -> dict:
        """Write changes with a new version and MAC. A state change must be one Figure 5 draws (else 409); it is
        recorded as a PAYMENT_EVENT. `actor` is who asked (the controller uses it for the audit event)."""
        old = p["state"]
        changed = bool(state) and state != old
        if changed:
            if state not in ALLOWED.get(old, set()):
                fail(409, "illegal_state_change", f"Illegal state change {old} -> {state}")
            fields["state"] = state
            # when the sweeper may step in if nothing else has moved this payment on (None = never)
            fields["state_deadline"] = time.time() + STATE_SECONDS[state] if state in STATE_SECONDS else None
        p.update(fields, version=p["version"] + 1)
        p["integrity_mac"] = Payment.mac(p)
        cols = [*fields, "version", "integrity_mac"]
        c.execute(f"UPDATE payment SET {', '.join(k + '=?' for k in cols)} WHERE id=?", [p[k] for k in cols] + [p["id"]])
        if changed:
            c.execute("INSERT INTO payment_event (payment_id, from_state, to_state, at) VALUES (?,?,?,?)",
                      (p["id"], old, state, time.time()))
        if arrow:
            trace.record(c, p["id"], *arrow)
        return p

    @staticmethod
    def attach_card(c: sqlite3.Connection, p: dict, card_token: str, last4: str, brand: str, fingerprint: str,
                    email: str, arrow: tuple[int, int] | None = None) -> dict:
        """Remember which card (by token, last 4, brand and fingerprint) pays this payment, and the email for the code
        and receipt. These come from the vault, never from the browser."""
        return Payment.update(c, p, arrow, method="card", card_token=card_token, card_last4=last4, brand=brand,
                              card_fingerprint=fingerprint, guest_email=email)

    @staticmethod
    def store_code_hash(c: sqlite3.Connection, p: dict, code_hash: str, arrow: tuple[int, int] | None = None) -> dict:
        """Keep only the SHA-256 of the emailed 6-digit code, and reset the attempt counter."""
        return Payment.update(c, p, arrow, otp_hash=code_hash, otp_tries=0)

    @staticmethod
    def record_attempt(c: sqlite3.Connection, p: dict, arrow: tuple[int, int] | None = None) -> dict:
        """attempt counter + 1 (3 tries)."""
        return Payment.update(c, p, arrow, otp_tries=p["otp_tries"] + 1)

    @staticmethod
    def attach_paynow(c: sqlite3.Connection, p: dict, qr_expires_at: float, arrow: tuple[int, int] | None = None) -> dict:
        return Payment.update(c, p, arrow, qr_expires_at=qr_expires_at)

    # ---------------------------------------------------------------- queries
    @staticmethod
    def find_unknown(c: sqlite3.Connection, now: float, arrow: tuple[int, int] | None = None) -> list[str]:
        """Ids of UNKNOWN payments older than the waiting time (state_deadline passed)."""
        ids = [r["id"] for r in c.execute("SELECT id FROM payment WHERE state='UNKNOWN' AND state_deadline<=?", (now,)).fetchall()]
        if arrow:
            for pid in ids:
                trace.record(c, pid, *arrow)
        return ids

    @staticmethod
    def find_stale(c: sqlite3.Connection, now: float) -> list[dict]:
        """Payments that stopped moving: PROCESSING, REQUIRES_ACTION or HELD past their deadline."""
        return [dict(r) for r in c.execute(
            "SELECT id, state FROM payment WHERE state IN ('PROCESSING','REQUIRES_ACTION','HELD') "
            "AND state_deadline IS NOT NULL AND state_deadline < ?", (now,)).fetchall()]

    @staticmethod
    def find_lapsed(c: sqlite3.Connection, now: float) -> list[str]:
        """CREATED payments whose checkout session ran out."""
        return [r["id"] for r in c.execute("SELECT id FROM payment WHERE state='CREATED' AND expires_at < ?", (now,)).fetchall()]

    @staticmethod
    def card_history(c: sqlite3.Connection, pid: str, fingerprint: str, window: float) -> tuple[int, bool]:
        """(earlier attempts with this card inside the velocity window, whether the card is new)."""
        uses = c.execute("SELECT COUNT(*) FROM payment WHERE card_fingerprint=? AND id!=? AND created_at>? "
                         "AND state!='CREATED'", (fingerprint, pid, time.time() - window)).fetchone()[0]
        paid = c.execute("SELECT 1 FROM payment WHERE card_fingerprint=? AND state IN ('SUCCEEDED','REFUNDED')",
                         (fingerprint,)).fetchone()
        return uses, not paid

    @staticmethod
    def other_uses_of_card(c: sqlite3.Connection, pid: str, fingerprint: str | None) -> int:
        if not fingerprint:
            return 0
        return c.execute("SELECT COUNT(*) FROM payment WHERE card_fingerprint=? AND id!=?", (fingerprint, pid)).fetchone()[0]

    @staticmethod
    def latest_of_merchant(c: sqlite3.Connection, merchant_id: str, limit: int) -> list[dict]:
        return [dict(r) for r in c.execute("SELECT * FROM payment WHERE merchant_id=? ORDER BY created_at DESC LIMIT ?",
                                           (merchant_id, limit)).fetchall()]

    @staticmethod
    def paid_total(c: sqlite3.Connection, merchant_id: str) -> int:
        return c.execute("SELECT COALESCE(SUM(amount_cents - refunded_cents),0) FROM payment "
                         "WHERE merchant_id=? AND state IN ('SUCCEEDED','REFUNDED')", (merchant_id,)).fetchone()[0]

    @staticmethod
    def latest(c: sqlite3.Connection, limit: int) -> list[dict]:
        return [dict(r) for r in c.execute("SELECT * FROM payment ORDER BY created_at DESC LIMIT ?", (limit,)).fetchall()]

    # ---------------------------------------------------------------- refunds (REFUND rows belong to a payment)
    @staticmethod
    def find_refund(c: sqlite3.Connection, merchant_id: str, key: str) -> dict | None:
        row = c.execute("SELECT * FROM refund WHERE merchant_id=? AND idempotency_key=?", (merchant_id, key)).fetchone()
        return dict(row) if row else None

    @staticmethod
    def reserve_refund(c: sqlite3.Connection, rid: str, p: dict, merchant_id: str, amount_cents: int, key: str) -> bool:
        """Reserve the Idempotency-Key BEFORE any money moves. Of two simultaneous requests with the same key only
        one can insert this row; False means another request already holds the key."""
        try:
            c.execute("INSERT INTO refund VALUES (?,?,?,?,?,?,?,?)",
                      (rid, p["id"], merchant_id, amount_cents, "PENDING", None, key, time.time()))
            return True
        except sqlite3.IntegrityError:
            return False

    @staticmethod
    def release_refund(c: sqlite3.Connection, rid: str) -> None:
        """Nothing moved at the acquirer: free the key so the merchant may retry with it."""
        c.execute("DELETE FROM refund WHERE id=?", (rid,))

    @staticmethod
    def confirm_refund(c: sqlite3.Connection, rid: str, acquirer_ref: str | None) -> None:
        if not c.in_transaction:
            c.execute("BEGIN IMMEDIATE")   # take the write lock first so two refunds cannot both read the old total
        c.execute("UPDATE refund SET status='SUCCEEDED', acquirer_ref=? WHERE id=?", (acquirer_ref, rid))

    # ---------------------------------------------------------------- demo helpers
    @staticmethod
    def tamper_amount(c: sqlite3.Connection, pid: str) -> None:
        """Demo only: multiply the amount directly in the database, bypassing the integrity MAC."""
        c.execute("UPDATE payment SET amount_cents = amount_cents * 10 WHERE id=?", (pid,))

    @staticmethod
    def delete_all(c: sqlite3.Connection) -> None:
        for t in ("payment", "payment_event", "refund"):
            c.execute(f"DELETE FROM {t}")
        c.execute("DELETE FROM sqlite_sequence WHERE name='payment_event'")
