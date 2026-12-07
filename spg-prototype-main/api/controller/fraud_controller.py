"""FraudController: scores a payment 0 to 100 with reasons and picks the band (tech doc 6.12).

The rules themselves are in api/fraud.py. This class runs them, stores the RISK_ASSESSMENT and records the arrows of
whichever diagram is running: Figure 12 for a card payment, Figure 13 when the band turns out to be Step-up, and
Figure 17 for PayNow."""
from __future__ import annotations

import sqlite3

from api import fraud
from common import trace
from common.entity.risk_assessment import RiskAssessment


class FraudController:
    @staticmethod
    def score(c: sqlite3.Connection, pid: str, amount_cents: int, card_uses_before: int = 0, new_card: bool = False,
              flow: str = "card") -> dict:
        """score(amount, card history): {score, band, reasons, model_version}, stored as a RISK_ASSESSMENT.

        flow "card" or "paynow". Arrows (call, create, return): Figure 12 steps 7-9, Figure 13 steps 2-4 for a card
        scored Step-up, Figure 17 steps 3-5 for PayNow."""
        risk = fraud.score(amount_cents=amount_cents, card_uses_before=card_uses_before, new_card=new_card)
        if flow == "paynow":
            fig, call, create, ret = 17, 3, 4, 5
        elif risk["band"] == "STEP_UP":
            fig, call, create, ret = 13, 2, 3, 4
        else:
            fig, call, create, ret = 12, 7, 8, 9
        trace.record(c, pid, fig, call)
        RiskAssessment.create(c, pid, risk, arrow=(fig, create))
        trace.record(c, pid, fig, ret, score=risk["score"], band=fraud.BAND_NAMES[risk["band"]])
        return risk
