"""The merchants spg-api knows. In the full design this is the MERCHANT and API_KEY tables with the secrets stored
hashed or encrypted; the prototype has one demo merchant, whose secrets come from keys/."""
from __future__ import annotations

from common import config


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
