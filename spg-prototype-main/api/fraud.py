"""Fraud engine: explainable rule scoring 0-100 (tech doc 6.12, RISK_ASSESSMENT).

Runs while the payer's funds are on hold, before any money moves.
Bands:  0-39 allow (capture)   40-59 stepup (second factor)
       60-84 hold (analyst)    85-100 block (release hold)

The Isolation Forest anomaly model, device and IP signals, country checks and blocklists in the tech doc
are later additions; these rules are the first version. Every point added is recorded as a reason with a
plain-language label, so a merchant or analyst can see why a payment scored what it did.
"""
from __future__ import annotations

BANDS = ((40, "allow"), (60, "stepup"), (85, "hold"), (101, "block"))
VELOCITY_WINDOW = 600      # seconds
VELOCITY_LIMIT = 4         # earlier attempts from one account inside the window (tech doc: "4 times in 10 minutes")
VELOCITY_POINTS = 35       # base 5 + 35 = 40: on its own, rapid repeat payments reach the step-up band


def score(amount_cents: int, recent_payments: int, first_payment: bool) -> dict:
    reasons = [("base", 5, "Starting score for every payment")]
    if amount_cents >= 80_000:
        reasons.append(("amount_very_high", 85, "Amount is S$800 or more"))
    elif amount_cents >= 30_000:
        reasons.append(("amount_high", 65, "Amount is S$300 or more"))
    elif amount_cents >= 10_000:
        reasons.append(("amount_above_normal", 40, "Amount is S$100 or more"))
    if first_payment:
        reasons.append(("new_payer", 10, "First completed payment from this payer"))
    if recent_payments >= VELOCITY_LIMIT:
        reasons.append(("velocity_account_high", VELOCITY_POINTS,
                        f"{recent_payments} other payment attempts from this payer in the last "
                        f"{VELOCITY_WINDOW // 60} minutes"))
    total = min(100, sum(p for _, p, _ in reasons))
    band = next(name for limit, name in BANDS if total < limit)
    return {"score": total, "band": band,
            "reasons": [{"factor": f, "points": p, "label": label} for f, p, label in reasons]}
