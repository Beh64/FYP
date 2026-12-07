"""How spg-api calls spg-vault over HTTP (the internal token stands in for mutual TLS).

The diagrams draw these as PaymentController -> VaultController.card_info and .authorise; the two are separate
services, so the call goes through this small client. Functions return the vault's JSON, or None when it could not be
reached, and the caller decides what that means.
"""
from __future__ import annotations

import httpx

from common import config


def _token() -> dict:
    return {"X-Internal-Token": config.secret("internal_token").hex()}


def card_info(card_token: str) -> httpx.Response | None:
    try:
        return httpx.get(f"{config.VAULT_ORIGIN}/tokens/{card_token}/info", headers=_token(), timeout=10)
    except httpx.HTTPError:
        return None


def authorise(body: dict) -> httpx.Response | None:
    try:
        return httpx.post(f"{config.VAULT_ORIGIN}/authorise", headers=_token(), timeout=config.ACQUIRER_TIMEOUT + 5, json=body)
    except httpx.HTTPError:
        return None


def refund(payment_ref: str, amount_cents: int) -> httpx.Response | None:
    try:
        return httpx.post(f"{config.VAULT_ORIGIN}/refund", headers=_token(), timeout=20,
                          json={"payment_ref": payment_ref, "amount_cents": amount_cents})
    except httpx.HTTPError:
        return None
