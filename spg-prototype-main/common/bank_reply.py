"""Checks a signed reply from the Simulated Bank before anyone acts on it."""
from __future__ import annotations

from .crypto import canonical, ecdsa_verify


def verify(bank_public_key, resp: dict | None, nonce: str) -> dict | None:
    """Return the reply only if the bank's ECDSA signature is valid and the nonce is ours."""
    if not resp or "reply" not in resp or "signature" not in resp:
        return None
    reply = resp["reply"]
    if not ecdsa_verify(bank_public_key, canonical(reply), resp["signature"]):
        return None
    if reply.get("nonce") != nonce:   # stops an old signed reply being replayed
        return None
    return reply
