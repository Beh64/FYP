"""AcquirerGateway: SPG's connection to the Simulated Acquirer (Figures 12 and 16).

An outbound boundary: it makes the HTTP call and returns the acquirer's raw signed answer, or None when the acquirer
did not answer. It never reads the answer's meaning (the caller verifies the signature and nonce) and never touches
an entity."""
from __future__ import annotations

import httpx

from common import config


def _token() -> dict:
    return {"X-Internal-Token": config.secret("internal_token").hex()}


class AcquirerGateway:
    @staticmethod
    def authorise(body: dict) -> dict | None:
        """authorise(card no., CVC, amount, nonce): the signed reply, or None on no reply in time."""
        try:
            r = httpx.post(f"{config.ACQUIRER_URL}/authorise", json=body, headers=_token(), timeout=config.ACQUIRER_TIMEOUT)
            r.raise_for_status()
            return r.json()
        except (httpx.HTTPError, ValueError):
            return None

    @staticmethod
    def status(payment_ref: str, nonce: str) -> dict | None:
        """status(payment ref, nonce): the signed final result of an earlier request, or None."""
        try:
            r = httpx.post(f"{config.ACQUIRER_URL}/status", headers=_token(), timeout=10,
                           json={"payment_ref": payment_ref, "nonce": nonce})
            return r.json()
        except (httpx.HTTPError, ValueError):
            return None

    @staticmethod
    def refund(payment_ref: str, amount_cents: int, nonce: str) -> dict | None:
        try:
            r = httpx.post(f"{config.ACQUIRER_URL}/refund", headers=_token(), timeout=10,
                           json={"payment_ref": payment_ref, "amount_cents": amount_cents, "nonce": nonce})
            return r.json()
        except (httpx.HTTPError, ValueError):
            return None
