"""ReconciliationController: asks the acquirer for the final result of UNKNOWN payments (tech doc 6.7, Figure 16).
Runs in spg-worker.

A payment with no acquirer reply is UNKNOWN. A minute later this controller asks the acquirer what became of it, checks
the signed answer, and tells spg-api to move the payment to SUCCEEDED or FAILED. It never submits the payment again."""
from __future__ import annotations

import secrets
import time
from contextlib import closing
from functools import lru_cache

import httpx

from common import acquirer_reply, config, schema, trace
from common.boundary.acquirer_gateway import AcquirerGateway
from common.entity.payment import Payment

_last_status_try: dict[str, float] = {}   # payment id -> when the acquirer was last asked (do not ask every tick)


@lru_cache
def _acquirer_pub():
    return config.public_key("acquirer_ecdsa_p256")


class ReconciliationController:
    @staticmethod
    def reconcile_unknown(now: float | None = None) -> int:
        """Reconcile every UNKNOWN payment that is due. Returns how many spg-api moved on."""
        now = now or time.time()
        internal = config.secret("internal_token").hex()
        with closing(schema.connect()) as c, c:
            due = Payment.find_unknown(c, now, arrow=(16, 10))
        done = 0
        for pid in due:
            if now - _last_status_try.get(pid, 0) < 5:
                continue
            _last_status_try[pid] = now
            nonce = secrets.token_hex(16)
            arrows = trace.Arrows()
            arrows.add(16, 11)                                   # status(payment ref, nonce)
            raw = AcquirerGateway.status(pid, nonce)
            arrows.add(16, 12)
            arrows.add(16, 13)
            arrows.add(16, 14)
            reply = ReconciliationController.verify_reply(raw, nonce, arrows)
            if not reply or reply.get("payment_ref") != pid:
                continue   # no genuine answer yet: stay UNKNOWN and ask again later
            with closing(schema.connect()) as c, c:
                arrows.flush(c, pid)
            try:
                r = httpx.post(f"{config.API_ORIGIN}/internal/payments/{pid}/reconcile", timeout=20,
                               headers={"X-Internal-Token": internal},
                               json={"result": reply["result"], "auth_code": reply.get("auth_code"),
                                     "reason": reply.get("reason")})
                done += r.status_code == 200
            except httpx.HTTPError:
                pass
        return done

    @staticmethod
    def verify_reply(raw: dict | None, nonce: str, arrows: trace.Arrows | None = None) -> dict | None:
        """verify_reply(): the acquirer's ECDSA signature and our nonce. Figure 16 step 15."""
        if arrows is not None:
            arrows.add(16, 15)
        return acquirer_reply.verify(_acquirer_pub(), raw, nonce)
