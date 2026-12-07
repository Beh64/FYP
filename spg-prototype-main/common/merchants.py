"""The merchants spg-api knows. In the full design this is the MERCHANT and API_KEY tables with the secrets stored
hashed or encrypted; the prototype has one demo merchant, whose secrets come from keys/."""
from __future__ import annotations

import time

from common import config
from common.crypto import hmac_sha256


def registry() -> dict[str, dict]:
    """API key (as sent in the SPG-Key header) -> merchant."""
    return {config.DEMO_API_KEY: {
        "id": config.DEMO_MERCHANT_ID, "name": config.DEMO_MERCHANT_NAME,
        "secret": config.secret("merchant_secret"),            # signs the merchant's requests to SPG
        "webhook_secret": config.secret("webhook_secret"),     # signs the events SPG sends to the merchant
        "webhook_url": f"{config.API_ORIGIN}/demo/webhook",
    }}


def by_id() -> dict[str, dict]:
    return {m["id"]: m for m in registry().values()}


def signed_headers(secret: bytes, raw: bytes, api_key: str = config.DEMO_API_KEY, idem: str | None = None,
                   ts: str | None = None) -> dict:
    """What a merchant's server sends to SPG (the demo shop and the tests use it): SPG-Key, SPG-Timestamp and
    SPG-Signature = hex(HMAC-SHA256(secret, timestamp + "." + body))."""
    ts = ts or str(int(time.time()))
    h = {"SPG-Key": api_key, "SPG-Timestamp": ts, "SPG-Signature": hmac_sha256(secret, ts.encode() + b"." + raw),
         "Content-Type": "application/json"}
    if idem:
        h["Idempotency-Key"] = idem
    return h
