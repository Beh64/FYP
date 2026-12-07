"""MerchantApiController: checks the merchant's key, HMAC signature and timestamp (tech doc 6.13, Figure 10).

    SPG-Key + SPG-Signature = hex(HMAC_SHA256(secret, SPG-Timestamp + '.' + body)); the timestamp must be within
    5 minutes (replay protection)."""
from __future__ import annotations

import time
from functools import lru_cache
from typing import Mapping

from common import merchants, trace
from common.crypto import hmac_ok
from common.errors import fail

SIGNATURE_WINDOW = 300


@lru_cache
def _registry() -> dict[str, dict]:
    return merchants.registry()


class MerchantApiController:
    SIGNATURE_WINDOW = SIGNATURE_WINDOW

    @staticmethod
    def authenticate(headers: Mapping[str, str], raw: bytes, arrows: trace.Arrows | None = None) -> dict:
        """authenticate(request): the merchant behind a signed request, or 401. `headers` are the request's headers and
        `raw` its body. Figure 10 steps 2 and 4 (the payment does not exist yet, so the arrows go to `arrows`)."""
        if arrows is not None:
            arrows.add(10, 2)
        merchant = MerchantApiController.verify_signature(headers, raw, arrows)
        if arrows is not None:
            arrows.add(10, 4)
        return merchant

    @staticmethod
    def verify_signature(headers: Mapping[str, str], raw: bytes, arrows: trace.Arrows | None = None) -> dict:
        """verify_signature(): key, HMAC, timestamp within 5 min. Figure 10 step 3."""
        if arrows is not None:
            arrows.add(10, 3)
        merchant = _registry().get(headers.get("spg-key", ""))
        if not merchant:
            fail(401, "api_key_invalid", "The API key is not recognised.")
        ts = headers.get("spg-timestamp", "")
        if not ts.isdigit() or abs(time.time() - int(ts)) > SIGNATURE_WINDOW or \
                not hmac_ok(merchant["secret"], ts.encode() + b"." + raw, headers.get("spg-signature", "")):
            fail(401, "signature_invalid", "The request signature does not match.")
        return merchant

    @staticmethod
    def merchant_named(merchant_id: str) -> dict:
        return {m["id"]: m for m in _registry().values()}[merchant_id]
