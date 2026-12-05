"""Checks a signed reply from the Simulated Acquirer before anyone acts on it (tech doc 7.5, Figure 20 steps 15-16)."""
from __future__ import annotations

from .crypto import canonical, ecdsa_verify


def verify(acquirer_public_key, resp: dict | None, nonce: str) -> dict | None:
    """Return the reply only if the acquirer's ECDSA P-256 signature is valid and the nonce is ours."""
    if not resp or "reply" not in resp or "signature" not in resp:
        return None
    reply = resp["reply"]
    if not ecdsa_verify(acquirer_public_key, canonical(reply), resp["signature"]):
        return None
    if reply.get("nonce") != nonce:   # stops an old signed reply being replayed
        return None
    return reply
