"""StepUpController: sends and checks the 6-digit step-up code (tech doc 6.9.2, Figure 13).

A payment scored 40 to 59 gets a code emailed to the checkout address. The code is stored only as a SHA-256 hash and
works for 5 minutes and 3 tries; after that the payment is BLOCKED and put in the review queue."""
from __future__ import annotations

import hashlib
import secrets
import sqlite3
import time
from contextlib import closing

from api.boundary.email_gateway import EmailGateway
from common import schema, trace
from common.entity.payment import Payment
from common.errors import fail

db = schema.connect
OTP_TRIES = 3


def _hash(pid: str, code: str) -> str:
    return hashlib.sha256(f"{pid}:{code}".encode()).hexdigest()


class StepUpController:
    OTP_TRIES = OTP_TRIES

    @staticmethod
    def start_challenge(c: sqlite3.Connection, p: dict, email: str) -> dict:
        """start_challenge(payment): make a code, keep its hash with a 5-minute expiry, and email the code.
        Figure 13 steps 6 to 9. The code is never returned to the browser."""
        pid = p["id"]
        trace.record(c, pid, 13, 6)
        code = f"{secrets.randbelow(10 ** 6):06d}"
        p = Payment.store_code_hash(c, p, _hash(pid, code), arrow=(13, 7))
        trace.record(c, pid, 13, 8)
        EmailGateway.send_code(c, email, code)
        trace.record(c, pid, 13, 9)
        return p

    @staticmethod
    def verify_code(pid: str, session_token: str, code: str) -> dict:
        """verify_code(session, code): check the emailed code. Right: PROCESSING, then authorise as in Figure 12.
        Wrong: count the try (3 tries). Expired, or the third wrong code: BLOCKED.
        Figure 13 steps 14 to 19, 22 and 23."""
        from api.controller.payment_controller import PaymentController   # PaymentController starts challenges too
        with closing(db()) as c, c:
            p = Payment.load(c, pid, arrow=(13, 15))
            trace.record(c, pid, 13, 14)
        PaymentController.check_session_token(session_token, p)
        if p["state"] != "REQUIRES_ACTION":
            fail(409, "not_waiting_for_code", f"Payment is {p['state']}, not waiting for a code")
        with closing(db()) as c, c:
            verdict = StepUpController.compare_code(c, p, code)
            if verdict == "expired":
                trace.record(c, pid, 13, 21)                       # the code expired: [3 wrong codes, or 5 minutes passed]
                PaymentController.block_after_failed_stepup(c, pid, "stepup_expired")
            else:
                p = Payment.record_attempt(c, Payment.load(c, pid), arrow=(13, 17))
                if verdict == "ok":
                    trace.record(c, pid, 13, 18)                   # [code correct]
                    p = PaymentController.resume_after_stepup(c, p)
                elif p["otp_tries"] >= OTP_TRIES:
                    trace.record(c, pid, 13, 21)                   # [3 wrong codes]
                    PaymentController.block_after_failed_stepup(c, pid, "stepup_failed")
        if verdict == "expired":
            fail(400, "code_expired", "The code expired, so the payment was cancelled. Nothing was charged.")
        if verdict == "ok":
            PaymentController.authorise(pid, "stepup")
        with closing(db()) as c:
            out = PaymentController.view(c, Payment.load(c, pid))
        if verdict == "wrong" and out["state"] == "REQUIRES_ACTION":
            fail(400, "wrong_code", f"Wrong code. {OTP_TRIES - p['otp_tries']} attempt(s) left.")
        return out

    @staticmethod
    def compare_code(c: sqlite3.Connection, p: dict, code: str) -> str:
        """compare_code(): 'expired' after 5 minutes, else 'ok' or 'wrong' by comparing hashes. Figure 13 step 16."""
        trace.record(c, p["id"], 13, 16)
        if (p["state_deadline"] or 0) < time.time():
            return "expired"
        ok = secrets.compare_digest(_hash(p["id"], code.strip()), p["otp_hash"] or "")
        return "ok" if ok else "wrong"
