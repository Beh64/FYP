"""ReviewController: the fraud analyst's queue and decisions (tech doc 6.4, Figure 15).

The ReviewConsole has already checked the analyst's role and MFA session (IdentityAccessController.require_analyst).
A decision is written to the audit log first; only then does an approved payment move on to the acquirer."""
from __future__ import annotations

from contextlib import closing

from api.controller.payment_controller import PaymentController
from common import schema, trace
from common.entity.audit_event import AuditEvent
from common.entity.payment import Payment
from common.entity.review_case import ReviewCase
from common.entity.risk_assessment import RiskAssessment
from common.errors import fail

db = schema.connect


class ReviewController:
    @staticmethod
    def list_held(status: str, arrows: trace.Arrows | None = None) -> list[dict]:
        """list_held(status): the payments waiting for review, largest first, masked card only. For HELD, each payment
        listed gets Figure 15 steps 3 to 7 (and the console's steps 1 and 2 from `arrows`)."""
        if status not in ("HELD", "BLOCKED"):
            fail(400, "invalid_request", "status must be HELD or BLOCKED")
        held = status == "HELD"
        out = []
        with closing(db()) as c, c:
            for case in ReviewCase.find_open(c, status, arrow=(15, 4) if held else None):
                pid = case["payment_id"]
                p = Payment.load(c, pid, arrow=(15, 5) if held else None, check_mac=False)
                risk = RiskAssessment.latest(c, pid, arrow=(15, 6) if held else None)
                out.append({"id": case["id"], "payment_id": pid, "order_ref": p["order_ref"],
                            "amount_cents": p["amount_cents"], "card": Payment.card_label(p), "state": p["state"],
                            "opened_for": case["opened_for"], "risk": risk,
                            "history": Payment.other_uses_of_card(c, pid, p["card_fingerprint"])})
                if held:
                    trace.record(c, pid, 15, 3)
                    trace.record(c, pid, 15, 7)
                    if arrows is not None:
                        arrows.flush(c, pid)
        return out

    @staticmethod
    def decide(rid: str, decision: str, reason: str, analyst_email: str, arrows: trace.Arrows) -> dict:
        """decide(review, APPROVE or REJECT, reason). The decision is audited first. APPROVE releases the payment to the
        acquirer; REJECT blocks it. Figure 15 steps 11 to 17."""
        decision = decision.upper()
        if decision not in ("APPROVE", "REJECT") or len(reason.strip()) < 3:
            fail(400, "invalid_request", "decision must be APPROVE or REJECT, with a reason")
        reason = reason.strip()
        actor = f"analyst:{analyst_email}"
        with closing(db()) as c, c:
            case = ReviewCase.get(c, rid)
            if not case:
                fail(404, "review_not_found", "review case not found")
            pid = case["payment_id"]
            p = Payment.load(c, pid)
            if case["decision"] is not None or p["state"] != "HELD":
                fail(409, "not_held", f"Payment is {p['state']}, not held for review")
            arrows.flush(c, pid)
            trace.record(c, pid, 15, 11)
            AuditEvent.append(c, actor, f"review.{decision.lower()}", {"payment_id": pid, "review_id": rid, "reason": reason},
                              arrow=(15, 12))
            ReviewCase.record_decision(c, case, analyst_email, decision, reason, arrow=(15, 13))
            if decision == "REJECT":
                trace.note(c, pid, f"Fraud analyst {analyst_email} decided: REJECT ({reason}). State BLOCKED.")
                PaymentController.block(c, pid, "analyst_rejected", actor)
            else:
                trace.note(c, pid, f"Fraud analyst {analyst_email} decided: APPROVE ({reason}).")
                PaymentController.release_held(c, p, actor)
        if decision == "APPROVE":
            PaymentController.authorise(pid, "review")
        with closing(db()) as c, c:
            p = Payment.load(c, pid)
            trace.record(c, pid, 15, 17)
            return PaymentController.view(c, p)
