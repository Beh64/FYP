"""PaymentController: creates sessions and moves a payment through its states (tech doc 6.4, Figure 5; Figures 10, 12,
13, 15, 16 and 17 show the calls into it).

It decides; the Payment entity enforces. Every state change goes through `move()`, which writes the new state with
Payment.set_state and then appends the AuditEvent, so the audit log and the PAYMENT_EVENT rows always agree.
The card number never reaches this service: spg-vault does the authorising (common/vault_client.py).

Which diagram arrow a call is depends on the path the payment is on. `authorise()` and `succeed()` take a `path`:

    allow, stepup, review   Figure 12 steps 11 to 23 (Figures 13 and 15 say "authorise as Figure 12")
    paynow                  Figure 17 steps 17 to 20
    reconcile               Figure 16 step 17
"""
from __future__ import annotations

import json
import logging
import re
import secrets
import sqlite3
import time
from contextlib import closing
from functools import lru_cache

from api import fraud
from api.boundary.email_gateway import EmailGateway
from api.controller.fraud_controller import FraudController
from api.controller.integrity_controller import IntegrityController
from api.controller.merchant_api_controller import MerchantApiController
from api.controller.step_up_controller import StepUpController
from common import bce, config, schema, trace, vault_client
from common.crypto import b64, canonical, hmac_ok, hmac_sha256, unb64
from common.entity.audit_event import AuditEvent
from common.entity.payment import Payment
from common.entity.receipt import Receipt
from common.entity.review_case import ReviewCase
from common.entity.risk_assessment import RiskAssessment
from common.entity.webhook_delivery import WebhookDelivery
from common.errors import fail
from common.timefmt import iso

log = logging.getLogger("spg-api")
db = schema.connect

EMAIL = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,120}\.[^@\s]{2,20}$")
OTP_TRIES = 3

# state -> the webhook event the merchant hears about
EVENT_FOR_STATE = {"SUCCEEDED": "payment.succeeded", "FAILED": "payment.failed", "HELD": "payment.held",
                   "BLOCKED": "payment.blocked", "EXPIRED": "payment.expired", "REFUNDED": "payment.refunded"}

# path -> (set_state arrow, audit arrow, issue_receipt arrow, Receipt.create arrow) of a payment that succeeded
SUCCESS_ARROWS = {
    "allow": ((12, 20), (12, 21), (12, 22), (12, 23)),
    "stepup": ((12, 20), (12, 21), (12, 22), (12, 23)),
    "review": ((12, 20), (12, 21), (12, 22), (12, 23)),
    "paynow": ((17, 17), (17, 18), (17, 19), (17, 20)),
    "reconcile": ((16, 17), None, None, None),
}

# what spg-vault reports it did while authorising -> the arrows of Figure 12 (all card paths use Figure 12 11-19)
VAULT_ARROWS = {"authorise": (11,), "mark_used": (12,), "decrypt": (13,), "request": (14, 15), "reply": (17,),
                "verified": (18,), "approved": (16, 19)}


@lru_cache
def _session_key() -> bytes:
    return config.secret("session_key")


class PaymentController:
    EMAIL = EMAIL
    OTP_TRIES = OTP_TRIES

    # ================================================================== Figure 10: create a session, open the checkout
    @staticmethod
    def create_session(merchant: dict, idem: str, body, arrows: trace.Arrows) -> tuple[dict, bool]:
        """create_session(merchant, order, idempotency key): (session, replayed). The same key again returns the
        original session and replayed=True, never a second one; the same key on another request is a 409.
        `body` has amount_cents, currency, order_reference, payment_methods and return_url. Figure 10 steps 5 to 8."""
        arrows.add(10, 5)
        if not (50 <= body.amount_cents <= 1_000_000) or body.currency != "SGD":
            fail(400, "invalid_request", "amount must be S$0.50 to S$10,000 in SGD")
        if not body.payment_methods or not set(body.payment_methods) <= {"card", "paynow"}:
            fail(400, "invalid_request", "payment_methods must be card and/or paynow")
        with closing(db()) as c:
            old = Payment.find_by_idempotency_key(c, merchant["id"], idem)
        if old:
            return PaymentController._replay(old, body), True
        with closing(db()) as c, c:
            p = Payment.create(c, merchant["id"], body.order_reference, body.amount_cents, body.payment_methods, idem,
                               body.return_url, arrow=(10, 6))
            if p is not None:
                AuditEvent.append(c, f"merchant:{merchant['id']}", "payment.created",
                                  {"payment_id": p["id"], "amount_cents": p["amount_cents"]}, arrow=(10, 7))
                arrows.flush(c, p["id"])
                trace.record(c, p["id"], 10, 8)
        if p is None:
            # two requests with the same key arrived together and the other one won: answer with its session
            with closing(db()) as c:
                old = Payment.find_by_idempotency_key(c, merchant["id"], idem)
            if not old:
                raise RuntimeError("payment could not be created")
            return PaymentController._replay(old, body), True
        return PaymentController.session_out(p), False

    @staticmethod
    def _replay(old: dict, body) -> dict:
        """Same key again: the original session. A different request is a client bug."""
        if (old["amount_cents"], old["order_ref"]) != (body.amount_cents, body.order_reference):
            fail(409, "idempotency_conflict", "This Idempotency-Key was used with a different request.")
        return PaymentController.session_out(old)

    @staticmethod
    def session_out(p: dict) -> dict:
        return {"id": p["id"], "session_id": p["id"], "state": p["state"],
                "checkout_url": f"{config.API_ORIGIN}/checkout/{p['id']}", "expires_at": iso(p["expires_at"])}

    @staticmethod
    def open_checkout(pid: str) -> dict:
        """open_checkout(session): what the hosted checkout page needs, with the amount taken from the server's record
        and bound into a signed session token. Figure 10 steps 11 to 13."""
        with closing(db()) as c, c:
            p = PaymentController.expire_if_due(c, Payment.load(c, pid, arrow=(10, 12)))
            trace.record(c, pid, 10, 11)
            data = {"id": p["id"], "merchant": MerchantApiController.merchant_named(p["merchant_id"])["name"],
                    "order_ref": p["order_ref"], "amount_cents": p["amount_cents"], "currency": p["currency"],
                    "state": p["state"], "payment_methods": json.loads(p["payment_methods"]),
                    "session_token": PaymentController.make_session_token(p), "vault_origin": config.VAULT_ORIGIN,
                    "demo": config.DEMO_MODE}
            trace.record(c, pid, 10, 13)
        return data

    @staticmethod
    def make_session_token(p: dict) -> str:
        payload = b64(canonical({"pid": p["id"], "m": p["merchant_id"], "amt": p["amount_cents"],
                                 "cur": p["currency"], "exp": int(p["expires_at"])}))
        return payload + "." + hmac_sha256(_session_key(), payload.encode())

    @staticmethod
    def check_session_token(token: str, p: dict) -> None:
        try:
            payload, sig = token.split(".")
        except ValueError:
            fail(400, "session_token_invalid", "Malformed session token")
        if not hmac_ok(_session_key(), payload.encode(), sig):
            fail(400, "session_token_invalid", "Session token signature is invalid: the checkout data was changed. Payment refused.")
        data = json.loads(unb64(payload))
        if (data["pid"], data["m"], data["amt"], data["cur"]) != (p["id"], p["merchant_id"], p["amount_cents"], p["currency"]):
            fail(400, "session_token_invalid", "Session token does not match this payment. Payment refused.")
        if data["exp"] < time.time():
            fail(400, "session_expired", "Checkout session expired")

    @staticmethod
    def expire_if_due(c: sqlite3.Connection, p: dict) -> dict:
        if p["state"] == "CREATED" and p["expires_at"] < time.time():
            p = PaymentController.move(c, p, "EXPIRED", decline_reason="session_expired")
            PaymentController.notify(c, p)
            c.commit()
        return p

    @staticmethod
    def open_for_payment(pid: str, session_token: str) -> dict:
        """The payment, if its session token is genuine and it is still waiting for payment (else 400 / 409)."""
        with closing(db()) as c:
            p = PaymentController.expire_if_due(c, Payment.load(c, pid))
        PaymentController.check_session_token(session_token, p)
        if p["state"] != "CREATED":
            fail(409, "already_processed", f"Payment is already {p['state']}")
        return p

    # ================================================================== Figure 12 / 13: confirm, score, act on the band
    @staticmethod
    def confirm(pid: str, session_token: str, card_token: str, email: str) -> dict:
        """confirm(session, card token, email): score the payment and act on the band. Allow goes straight on to the
        acquirer (Figure 12); Step-up emails a code (Figure 13); Hold waits for an analyst (Figure 15); Block stops."""
        p = PaymentController.open_for_payment(pid, session_token)
        if "card" not in json.loads(p["payment_methods"]):
            fail(400, "method_not_enabled", "Card is not enabled for this payment")
        email = email.strip()
        if not EMAIL.match(email):
            fail(400, "invalid_email", "Please enter a valid email address: the receipt and any code are sent there.")
        info = PaymentController._card_info(card_token)       # last4, brand and fingerprint come from the vault
        with closing(db()) as c, c:
            p = Payment.attach_card(c, Payment.load(c, pid), card_token, info["last4"], info["brand"],
                                    info["fingerprint"], email, arrow=(12, 6))
            for fig, step in info["flow"]:                    # what the vault did: tokenise (Figure 11) and card_info
                trace.record(c, pid, fig, step)
            uses, new_card = Payment.card_history(c, pid, info["fingerprint"], fraud.VELOCITY_WINDOW)
            risk = FraudController.score(c, pid, p["amount_cents"], uses, new_card)
            band = risk["band"]
            trace.record(c, pid, *((13, 1) if band == "STEP_UP" else (12, 2)))
            if band == "ALLOW":
                p = PaymentController.move(c, p, "PROCESSING", arrow=(12, 10))
            elif band == "STEP_UP":
                p = PaymentController.move(c, p, "REQUIRES_ACTION", arrow=(13, 5))
                StepUpController.start_challenge(c, p, email)
                trace.record(c, pid, 13, 10)
            elif band == "HOLD":
                p = PaymentController.move(c, p, "HELD")
                ReviewCase.create(c, pid, "HELD")
                trace.note(c, pid, "Suspicious (score 60-84): payment HELD for a fraud analyst. Nothing is charged until they decide.")
                PaymentController.notify(c, p)
            else:
                PaymentController.block(c, pid, "fraud_block")
                trace.note(c, pid, "Score 85-100: payment BLOCKED. Nothing was charged.")
        if band == "ALLOW":
            PaymentController.authorise(pid, "allow")
        with closing(db()) as c, c:
            p = Payment.load(c, pid)
            if band == "ALLOW" and p["state"] == "SUCCEEDED":
                trace.record(c, pid, 12, 24)
            return PaymentController.view(c, p)

    @staticmethod
    def _card_info(card_token: str) -> dict:
        r = vault_client.card_info(card_token)
        if r is None:
            fail(502, "vault_unreachable", "The card vault could not be reached. Nothing was charged.")
        if r.status_code != 200:
            fail(400, "card_token_invalid", "That card token is not valid. Please enter the card again.")
        return r.json()

    @staticmethod
    def resume_after_stepup(c: sqlite3.Connection, p: dict) -> dict:
        """The code was right: PROCESSING, and the payment is authorised next as in Figure 12. Figure 13 step 19."""
        return PaymentController.move(c, p, "PROCESSING", arrow=(13, 19), otp_hash=None)

    @staticmethod
    def block_after_failed_stepup(c: sqlite3.Connection, pid: str, reason: str, actor: str = "system") -> dict:
        """Three wrong codes, or five minutes passed: BLOCKED and a review case. Figure 13 steps 22 and 23."""
        return PaymentController.block(c, pid, reason, actor, case="stepup_failed", arrow=(13, 22), case_arrow=(13, 23))

    @staticmethod
    def release_held(c: sqlite3.Connection, p: dict, actor: str) -> dict:
        """The analyst approved a HELD payment: PROCESSING. The caller then calls authorise(pid, "review") once its
        transaction is committed. Figure 15 steps 14 and 15."""
        trace.record(c, p["id"], 15, 14)
        return PaymentController.move(c, p, "PROCESSING", actor, arrow=(15, 15))

    # ================================================================== authorising with the vault
    @staticmethod
    def authorise(pid: str, path: str) -> dict:
        """PROCESSING -> SUCCEEDED / FAILED / UNKNOWN. Asks spg-vault to authorise with the acquirer exactly once.
        Whatever happens, the payment is never submitted a second time."""
        with closing(db()) as c:
            p = Payment.load(c, pid)
        if p["state"] != "PROCESSING":
            fail(409, "not_processing", f"Payment is {p['state']}, not ready to authorise")
        res, why = None, "timeout"
        r = vault_client.authorise({"token": p["card_token"], "payment_ref": pid, "amount_cents": p["amount_cents"],
                                    "currency": p["currency"], "nonce": secrets.token_hex(16)})
        try:
            if r is not None and r.status_code == 200:
                res = r.json()
            elif r is not None and r.status_code in (404, 409):
                res, why = {"result": "declined", "reason": "card_token_invalid", "events": ["authorise"]}, ""
        except ValueError:
            pass
        with closing(db()) as c, c:
            if res is None or res["result"] == "no_reply":
                PaymentController._trace_vault(c, pid, (res or {}).get("events", ["authorise"]), False)
                return PaymentController.mark_unknown(c, pid, (res or {}).get("reason") or why)
            approved = res["result"] == "approved"
            PaymentController._trace_vault(c, pid, res["events"], approved)
            if approved:
                return PaymentController.succeed(c, pid, res["auth_code"], "system", path)
            return PaymentController.decline(c, pid, res["reason"] or "declined")

    @staticmethod
    def _trace_vault(c: sqlite3.Connection, pid: str, events: list[str], approved: bool) -> None:
        """Record Figure 12 steps 11 to 19 for what the vault reported (it ran in another process)."""
        for ev in events + (["approved"] if approved else []):
            for step in VAULT_ARROWS.get(ev, ()):
                trace.record(c, pid, 12, step)

    # ================================================================== outcomes
    @staticmethod
    def move(c: sqlite3.Connection, p: dict, state: str | None, actor: str = "system",
             arrow: tuple[int, int] | None = None, audit_arrow: tuple[int, int] | None = None, **fields) -> dict:
        """The one way a payment changes state: Payment.set_state, then the AuditEvent (payment.<state>).
        With state None only the fields change."""
        old = p["state"]
        p = Payment.set_state(c, p, state, actor, arrow, **fields)
        if state and state != old:
            AuditEvent.append(c, actor, f"payment.{state.lower()}", {"payment_id": p["id"], "from": old, "version": p["version"]},
                              arrow=audit_arrow)
        return p

    @staticmethod
    def notify(c: sqlite3.Connection, p: dict) -> None:
        """Webhook for the new state (if the merchant should hear about it)."""
        if p["state"] in EVENT_FOR_STATE:
            WebhookDelivery.create(c, p, EVENT_FOR_STATE[p["state"]])

    @staticmethod
    def succeed(c: sqlite3.Connection, pid: str, auth_code: str | None, actor: str, path: str) -> dict:
        """PROCESSING / UNKNOWN -> SUCCEEDED: integrity MAC, audit event, Ed25519 receipt, webhook and email jobs."""
        state_arrow, audit_arrow, receipt_arrow, create_arrow = SUCCESS_ARROWS[path]
        p = PaymentController.move(c, Payment.load(c, pid), "SUCCEEDED", actor, arrow=state_arrow, audit_arrow=audit_arrow,
                                   auth_code=auth_code)
        name = MerchantApiController.merchant_named(p["merchant_id"])["name"]
        receipt = IntegrityController.issue_receipt(c, p, name, arrow=receipt_arrow, create_arrow=create_arrow)
        PaymentController.notify(c, p)
        EmailGateway.send_receipt(c, p["guest_email"], receipt)
        return p

    @staticmethod
    def decline(c: sqlite3.Connection, pid: str, reason: str, actor: str = "system",
                arrow: tuple[int, int] | None = None) -> dict:
        p = PaymentController.move(c, Payment.load(c, pid), "FAILED", actor, arrow=arrow, decline_reason=reason)
        trace.note(c, pid, f"The acquirer declined the payment ({reason}). State FAILED: nothing was charged.")
        PaymentController.notify(c, p)
        return p

    @staticmethod
    def mark_unknown(c: sqlite3.Connection, pid: str, why: str) -> dict:
        p = PaymentController.move(c, Payment.load(c, pid), "UNKNOWN", "system", decline_reason=why)
        trace.note(c, pid, "No reply from the acquirer in time, so the payment is UNKNOWN. SPG will ask the acquirer for the "
                           "final result and will never submit it again.")
        return p

    @staticmethod
    def block(c: sqlite3.Connection, pid: str, reason: str, actor: str = "system", case: str | None = None,
              arrow: tuple[int, int] | None = None, case_arrow: tuple[int, int] | None = None) -> dict:
        p = PaymentController.move(c, Payment.load(c, pid), "BLOCKED", actor, arrow=arrow, decline_reason=reason)
        if case:
            ReviewCase.create(c, pid, case, arrow=case_arrow)
        PaymentController.notify(c, p)
        return p

    @staticmethod
    def apply_final_result(pid: str, result: str, auth_code: str | None, reason: str | None) -> dict:
        """apply_final_result(payment, result): the acquirer's answer for an UNKNOWN payment, already signature-checked
        by spg-worker: SUCCEEDED or FAILED, never re-submitted. Figure 16 steps 16 and 17."""
        with closing(db()) as c, c:
            p = Payment.load(c, pid)
            trace.record(c, pid, 16, 16)
            if p["state"] != "UNKNOWN":
                fail(409, "not_unknown", f"Payment is {p['state']}, not UNKNOWN")
            if result == "approved":
                p = PaymentController.succeed(c, pid, auth_code, "spg-worker", "reconcile")
            else:
                p = PaymentController.decline(c, pid, reason or "acquirer_has_no_record", "spg-worker", arrow=(16, 17))
            return PaymentController.view(c, p)

    @staticmethod
    def complete_paynow(c: sqlite3.Connection, p: dict, bank_txn_id: str) -> dict:
        """complete_paynow(payment, bank txn id): the bank confirmed, so PROCESSING then SUCCEEDED. Figure 17 steps 16 to 20."""
        trace.record(c, p["id"], 17, 16)
        PaymentController.move(c, p, "PROCESSING", "bank")
        return PaymentController.succeed(c, p["id"], bank_txn_id, "bank", "paynow")

    # ================================================================== views
    @staticmethod
    def view(c: sqlite3.Connection, p: dict) -> dict:
        """What the merchant API and the pages may see of a payment: never a card number or a secret."""
        rc = Receipt.for_payment(c, p["id"])
        return {"id": p["id"], "session_id": p["id"],
                "merchant": MerchantApiController.merchant_named(p["merchant_id"])["name"],
                "order_ref": p["order_ref"], "amount_cents": p["amount_cents"], "refunded_cents": p["refunded_cents"],
                "currency": p["currency"], "state": p["state"], "method": p["method"], "card": Payment.card_label(p),
                "risk": RiskAssessment.latest(c, p["id"]), "decline_reason": p["decline_reason"],
                "auth_code": p["auth_code"], "receipt": rc["body"] if rc else None,
                "receipt_signature": rc["signature"] if rc else None}

    @staticmethod
    def get_status(pid: str) -> dict:
        """get_status(session): what the checkout and outcome pages poll. Payment ids are unguessable; no card number
        or secret is included. Figure 12 steps 26 and 27 for a card payment, Figure 17 steps 23 and 24 for PayNow."""
        with closing(db()) as c, c:
            p = Payment.load(c, pid, check_mac=False)
            if p["state"] == "SUCCEEDED":
                fig, call, ret = (17, 23, 24) if p["method"] == "paynow" else (12, 26, 27)
                trace.record(c, pid, fig, call)
                trace.record(c, pid, fig, ret)
            return {**PaymentController.view(c, p), "integrity_ok": Payment.mac_ok(p), "trace": trace.for_payment(c, pid),
                    "figures": {str(k): v for k, v in bce.TITLES.items()}}

    @staticmethod
    def open_outcome(pid: str) -> None:
        """The outcome page was opened. For a card payment that is Figure 12 step 25; an unknown id is ignored."""
        with closing(db()) as c, c:
            p = Payment.find(c, pid)
            if p and p["method"] == "card":
                trace.record(c, pid, 12, 25)

    @staticmethod
    def get_payment(merchant: dict, pid: str) -> dict:
        """Server-confirmed state for the merchant."""
        with closing(db()) as c:
            p = Payment.load(c, pid)
            if p["merchant_id"] != merchant["id"]:
                fail(404, "payment_not_found", "payment not found")
            return PaymentController.view(c, p)

    @staticmethod
    def list_payments(merchant: dict) -> dict:
        with closing(db()) as c:
            return {"data": [PaymentController.view(c, p) for p in Payment.latest_of_merchant(c, merchant["id"], 50)]}

    # ================================================================== refunds (PAY-04)
    @staticmethod
    def refund(merchant: dict, idem: str, payment_id: str, amount_cents: int) -> dict:
        """Refund through spg-vault to the acquirer, checking the integrity MAC first."""
        def existing() -> dict | None:
            with closing(db()) as c:
                return Payment.find_refund(c, merchant["id"], idem)

        if (old := existing()):
            return PaymentController._replay_refund(old, payment_id, amount_cents)
        with closing(db()) as c:
            p = Payment.load(c, payment_id)
        if p["merchant_id"] != merchant["id"]:
            fail(404, "payment_not_found", "payment not found")
        if p["state"] != "SUCCEEDED":
            fail(409, "not_refundable", f"Only SUCCEEDED payments can be refunded (this one is {p['state']})")
        if not 0 < amount_cents <= p["amount_cents"] - p["refunded_cents"]:
            fail(400, "invalid_request", "Refund must be more than 0 and no more than the amount not yet refunded")

        # Reserve the Idempotency-Key BEFORE any money moves. Of two simultaneous requests with the same key only
        # one can reserve it; the other is turned away here and never reaches the acquirer.
        rid = "rf_" + secrets.token_hex(6)
        with closing(db()) as c, c:
            reserved = Payment.reserve_refund(c, rid, p, merchant["id"], amount_cents, idem)
        if not reserved:
            if (old := existing()):
                return PaymentController._replay_refund(old, payment_id, amount_cents)
            raise RuntimeError("refund could not be reserved")

        r = vault_client.refund(p["id"], amount_cents)
        try:
            res = ({"result": "no_reply", "reason": "vault_unreachable"} if r is None else
                   r.json() if r.status_code == 200 else {"result": "no_reply", "reason": "vault_error"})
        except ValueError:
            res = {"result": "no_reply", "reason": "vault_unreachable"}
        if res["result"] != "refunded":
            with closing(db()) as c, c:
                Payment.release_refund(c, rid)   # nothing moved: the merchant may retry with this key
            fail(502, "refund_failed", f"The acquirer did not confirm the refund ({res.get('reason')})")
        actor = f"merchant:{merchant['id']}"
        with closing(db()) as c, c:
            Payment.confirm_refund(c, rid, res.get("refund_ref"))
            p = Payment.load(c, p["id"])
            refunded = p["refunded_cents"] + amount_cents
            p = PaymentController.move(c, p, "REFUNDED" if refunded == p["amount_cents"] else None, actor,
                                       refunded_cents=refunded)
            AuditEvent.append(c, actor, "refund.created", {"payment_id": p["id"], "refund_id": rid, "amount_cents": amount_cents})
            trace.note(c, p["id"], f"Refund {rid} of S${amount_cents / 100:.2f} confirmed by the acquirer "
                                   "(signature and nonce verified by spg-vault).")
            if p["state"] == "REFUNDED":
                PaymentController.notify(c, p)
            else:   # a part refund keeps the payment SUCCEEDED, but the merchant still hears about it
                WebhookDelivery.create(c, p, "payment.refunded")
        return {"refund_id": rid, "status": "SUCCEEDED", "payment_state": p["state"], "refunded_cents": p["refunded_cents"]}

    @staticmethod
    def _replay_refund(old: dict, payment_id: str, amount_cents: int) -> dict:
        """A repeat of an earlier refund request returns that refund; the same key on another request is refused."""
        if (old["payment_id"], old["amount_cents"]) != (payment_id, amount_cents):
            fail(409, "idempotency_conflict", "This Idempotency-Key was used with a different request.")
        if old["status"] != "SUCCEEDED":   # the first request is still talking to the acquirer
            fail(409, "request_in_progress", "The first request with this key is still running; retry shortly.")
        return {"refund_id": old["id"], "status": "SUCCEEDED", "replayed": True}

    # ================================================================== the sweeper
    @staticmethod
    def sweep_once() -> list[str]:
        """Move payments that stopped moving, so nothing stays half-done for ever.

          PROCESSING past 3x the acquirer timeout (interrupted request) .. UNKNOWN (spg-worker reconciles; never re-submitted)
          REQUIRES_ACTION past its 5-minute code window ................... BLOCKED
          HELD past the analyst review window ............................ EXPIRED
          CREATED and past its checkout expiry ........................... EXPIRED

        Returns the ids it changed."""
        now = time.time()
        done: list[str] = []
        with closing(db()) as c:
            stale = Payment.find_stale(c, now)
            lapsed = Payment.find_lapsed(c, now)
        for r in stale:
            try:
                with closing(db()) as c, c:
                    if r["state"] == "PROCESSING":
                        PaymentController.mark_unknown(c, r["id"], "interrupted")
                    elif r["state"] == "REQUIRES_ACTION":
                        PaymentController.block_after_failed_stepup(c, r["id"], "stepup_expired", "sweeper")
                    else:
                        p = PaymentController.move(c, Payment.load(c, r["id"]), "EXPIRED", "sweeper",
                                                   decline_reason="review_timeout")
                        PaymentController.notify(c, p)
                done.append(r["id"])
            except Exception:   # HTTPException from a guarded transition, or a tampered row: skip it, keep sweeping
                log.exception("sweeper skipped %s", r["id"])
        for pid in lapsed:
            try:
                with closing(db()) as c, c:
                    p = PaymentController.move(c, Payment.load(c, pid), "EXPIRED", "sweeper", decline_reason="session_expired")
                    PaymentController.notify(c, p)
                done.append(pid)
            except Exception:
                log.exception("sweeper skipped %s", pid)
        return done
