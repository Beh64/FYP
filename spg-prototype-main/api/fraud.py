"""Fraud engine: explainable rule scoring 0-100 (tech doc 8.2, RISK_SCORE / RISK_REASON).

Runs while the payer's funds are on hold, before any money moves.
Bands:  0-39 allow (capture)   40-59 stepup (second factor)
       60-84 hold (analyst)    85-100 block (release hold)

The anomaly model in the tech doc is a later addition; these rules are the
first version and every point added is recorded as a reason.
"""
from __future__ import annotations

BANDS = ((40, "allow"), (60, "stepup"), (85, "hold"), (101, "block"))
VELOCITY_WINDOW = 600      # seconds
VELOCITY_LIMIT = 3         # payments from one account inside the window


def score(amount_cents: int, recent_payments: int, first_payment: bool) -> dict:
    reasons = [("base", 5)]
    if amount_cents >= 80_000:
        reasons.append(("amount_very_high", 85))
    elif amount_cents >= 30_000:
        reasons.append(("amount_high", 65))
    elif amount_cents >= 10_000:
        reasons.append(("amount_above_normal", 40))
    if first_payment:
        reasons.append(("new_payer", 10))
    if recent_payments >= VELOCITY_LIMIT:
        reasons.append(("velocity_account_high", 30))
    total = min(100, sum(p for _, p in reasons))
    band = next(name for limit, name in BANDS if total < limit)
    return {"score": total, "band": band, "reasons": [{"factor": f, "points": p} for f, p in reasons]}
