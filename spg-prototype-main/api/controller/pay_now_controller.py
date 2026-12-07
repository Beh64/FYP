"""PayNowController: builds the PayNow QR code and handles the bank's callback (Figure 17).

PayNow is offered only when the fraud band is Allow. The QR holds a reference that carries an HMAC, so SPG can tell its
own reference when the bank calls back; the callback is ECDSA-signed and checked for reference, amount, expiry and
"not already paid" before the payment succeeds."""
from __future__ import annotations

import json
import secrets
import time
from contextlib import closing
from functools import lru_cache

import segno
from pydantic import BaseModel

from api.controller.fraud_controller import FraudController
from api.controller.merchant_api_controller import MerchantApiController
from api.controller.payment_controller import EMAIL, PaymentController
from common import config, emvqr, schema, trace
from common.crypto import ecdsa_verify, hmac_sha256
from common.entity.audit_event import AuditEvent
from common.entity.payment import Payment
from common.errors import fail
from common.timefmt import iso

db = schema.connect
QR_MINUTES = 10


@lru_cache
def _session_key() -> bytes:
    return config.secret("session_key")


@lru_cache
def _bank_key():
    return config.public_key("acquirer_ecdsa_p256")


class PayNowCallbackIn(BaseModel):
    ref: str
    amount_cents: int
    bank_txn_id: str


def paynow_ref(pid: str) -> str:
    """The reference in the QR: the payment id plus an HMAC, so SPG can tell its own reference at the callback."""
    return pid + "." + hmac_sha256(_session_key(), ("paynow:" + pid).encode())[:12]


class PayNowController:
    QR_MINUTES = QR_MINUTES

    @staticmethod
    def start_paynow(pid: str, session_token: str, email: str | None) -> dict:
        """start_paynow(session, email): the fraud score must be Allow, then the SGQR payload with its CRC-16 and a
        10-minute expiry. Figure 17 steps 2 to 8."""
        p = PaymentController.open_for_payment(pid, session_token)
        if "paynow" not in json.loads(p["payment_methods"]):
            fail(400, "method_not_enabled", "PayNow is not enabled for this payment")
        email = (email or "").strip() or None
        if email and not EMAIL.match(email):
            fail(400, "invalid_email", "Please enter a valid email address.")
        with closing(db()) as c, c:
            trace.record(c, pid, 17, 2)
            p = Payment.update(c, Payment.load(c, pid), method="paynow", guest_email=email or p["guest_email"])
            risk = FraudController.score(c, pid, p["amount_cents"], flow="paynow")
            if risk["band"] != "ALLOW":     # PayNow needs a fraud band of Allow (Figure 17 step 5)
                trace.note(c, pid, f"Fraud score {risk['score']} is not Allow, so PayNow is not offered for this payment.")
                fail(409, "paynow_not_available", "PayNow is not available for this payment. Please pay by card.")
            expiry = min(p["expires_at"], time.time() + QR_MINUTES * 60)
            payload = PayNowController.build_qr(c, p, expiry)
            Payment.attach_paynow(c, p, expiry, arrow=(17, 7))
            trace.record(c, pid, 17, 8)
        return {"qr_payload": payload, "qr_image": segno.make(payload, error="m").svg_data_uri(scale=5),
                "expires_at": iso(expiry), "bank_app_url": config.BANK_APP_URL}

    @staticmethod
    def build_qr(c, p: dict, expiry: float) -> str:
        """build_qr(): the SGQR (EMVCo) payload: proxy UEN, amount, signed reference, expiry, CRC-16. Figure 17 step 6."""
        trace.record(c, p["id"], 17, 6)
        return emvqr.build(uen=config.DEMO_MERCHANT_UEN, amount_cents=p["amount_cents"],
                           merchant_name=MerchantApiController.merchant_named(p["merchant_id"])["name"],
                           reference=paynow_ref(p["id"]), expiry_yyyymmdd=time.strftime("%Y%m%d", time.gmtime(expiry)))

    @staticmethod
    def handle_callback(raw: bytes, signature: str, arrows: trace.Arrows) -> dict:
        """handle_callback(body, signature): the Simulated Bank's signed callback {ref, amount, bank txn id}. If it
        checks out the payment is completed. Figure 17 steps 14 to 21. `arrows` holds step 13 from BankCallbackApi.

        The banking app (Figure 17 steps 10 to 12) runs in the acquirer's process. Only a QR that was scanned, checked
        and confirmed makes the bank call back, so a verified callback is the proof those three arrows happened."""
        arrows.add(17, 14)
        with closing(db()) as c, c:
            p, cb = PayNowController.verify_callback(c, raw, signature, arrows)
            for step in (10, 11, 12):
                arrows.add(17, step)
            arrows.flush(c, p["id"])
            p = PaymentController.complete_paynow(c, p, cb.bank_txn_id)
            trace.record(c, p["id"], 17, 21)
            return PaymentController.view(c, p)

    @staticmethod
    def verify_callback(c, raw: bytes, signature: str, arrows: trace.Arrows) -> tuple[dict, PayNowCallbackIn]:
        """verify_callback(): the bank's signature, the reference, the amount, the QR expiry and not already paid. A
        replayed or forged callback is refused and audited. Figure 17 step 15."""
        arrows.add(17, 15)
        if not ecdsa_verify(_bank_key(), raw, signature):
            PayNowController._reject(c, "bad_signature", 401, "Bank signature invalid: callback rejected, no payment made")
        try:
            cb = PayNowCallbackIn.model_validate_json(raw)
        except ValueError:
            fail(400, "invalid_request", "Malformed callback")
        pid, _, mac = cb.ref.partition(".")
        if not secrets.compare_digest(mac, hmac_sha256(_session_key(), ("paynow:" + pid).encode())[:12]):
            PayNowController._reject(c, "bad_reference", 400, "The reference is not one SPG issued: callback rejected")
        p = PaymentController.expire_if_due(c, Payment.load(c, pid))
        if p["state"] != "CREATED":      # a callback for an already-paid reference is ignored (replay protection)
            PayNowController._reject(c, "not_created", 409, f"Payment is already {p['state']}", code="already_paid",
                                     payment_id=pid, state=p["state"])
        if p["method"] != "paynow" or p["qr_expires_at"] is None:
            fail(400, "callback_invalid", "PayNow was not chosen for this payment")
        if cb.amount_cents != p["amount_cents"]:
            PayNowController._reject(c, "amount_mismatch", 400, "Amount does not match the payment: callback rejected",
                                     code="amount_mismatch", payment_id=pid)
        if time.time() > p["qr_expires_at"] + 5:
            fail(400, "qr_expired", "The QR code expired")
        return p, cb

    @staticmethod
    def _reject(c, reason: str, status: int, message: str, code: str = "callback_invalid", **data) -> None:
        """Audit a refused callback, keep that audit entry (raising would roll it back), and answer with the error."""
        AuditEvent.append(c, "bank", "paynow.callback_rejected", {"reason": reason, **data})
        c.commit()
        fail(status, code, message)
