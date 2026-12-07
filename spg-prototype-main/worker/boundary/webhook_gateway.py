"""WebhookGateway: SPG's connection to the merchant's webhook URL (Figure 16).

An outbound boundary: one signed POST, and what came back. It does not sign, retry or touch an entity;
WebhookController does that."""
from __future__ import annotations

import httpx


class WebhookGateway:
    @staticmethod
    def post(url: str, body: str, timestamp: str, signature: str) -> tuple[bool, str]:
        """POST the event with SPG-Timestamp and SPG-Signature. Returns (delivered, status text): delivered is True for
        any 2xx answer, and the status is the HTTP code or 'unreachable'."""
        try:
            r = httpx.post(url, content=body, timeout=5,
                           headers={"Content-Type": "application/json", "SPG-Timestamp": timestamp, "SPG-Signature": signature})
            return r.status_code < 300, str(r.status_code)
        except httpx.HTTPError:
            return False, "unreachable"
