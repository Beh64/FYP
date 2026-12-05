"""Fraud Engine: explainable rule scoring 0-100 (tech doc 6.12, RISK_ASSESSMENT).

    score(features) -> RiskAssessment { score, band, reasons[], model_version }

Bands (tech doc 6.7 / 6.12):  0-39 Allow    40-59 Step-up    60-84 Hold    85-100 Block

Each rule that fires adds its points and a reason code, for example VELOCITY_CARD_10M (+30), and the label is the
plain-language text shown to merchants and analysts ("Card used 4 times in 10 minutes").

Not built yet (tech doc 6.12): the Isolation Forest anomaly model, country mismatch, device and IP velocity,
blocklists, and merchant rules. The rules here use what the prototype can see: amount, card and card history.
"""
from __future__ import annotations

BANDS = ((40, "ALLOW"), (60, "STEP_UP"), (85, "HOLD"), (101, "BLOCK"))
BAND_NAMES = {"ALLOW": "Allow", "STEP_UP": "Step-up", "HOLD": "Hold", "BLOCK": "Block"}
VELOCITY_WINDOW = 600        # seconds (10 minutes)
VELOCITY_USES = 4            # a card used this many times in the window, counting this payment
VELOCITY_POINTS = 30
MODEL_VERSION = "rules-1"


def score(*, amount_cents: int, card_uses_before: int = 0, new_card: bool = False) -> dict:
    """`card_uses_before`: earlier payment attempts with the same card fingerprint in the window (declined ones too,
    because a run of declines is what card testing looks like). `new_card`: no earlier successful payment."""
    reasons = [("BASE", 10, "Starting score for every payment")]
    if amount_cents >= 80_000:
        reasons.append(("AMOUNT_OVER_800", 85, "Amount is S$800 or more"))
    elif amount_cents >= 30_000:
        reasons.append(("AMOUNT_OVER_300", 65, "Amount is S$300 or more"))
    elif amount_cents >= 10_000:
        reasons.append(("AMOUNT_OVER_100", 40, "Amount is S$100 or more"))
    if new_card:
        reasons.append(("NEW_CARD", 5, "Card has no earlier successful payment"))
    if card_uses_before + 1 >= VELOCITY_USES:
        reasons.append(("VELOCITY_CARD_10M", VELOCITY_POINTS,
                        f"Card used {card_uses_before + 1} times in {VELOCITY_WINDOW // 60} minutes"))
    total = min(100, sum(p for _, p, _ in reasons))
    band = next(name for limit, name in BANDS if total < limit)
    return {"score": total, "band": band, "model_version": MODEL_VERSION,
            "reasons": [{"code": c, "points": p, "label": label} for c, p, label in reasons]}
