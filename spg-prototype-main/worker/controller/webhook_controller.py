"""WebhookController: signs and delivers webhooks, with retries (Figure 16). Runs in spg-worker.

  take job -> sign timestamp + body (HMAC-SHA256) -> POST with the SPG-Signature header
  2xx: mark delivered.  Anything else: retry with back-off (1m, 5m, 30m, 2h, 6h), then flag it failed.

The queue the TD draws as Redis is the webhook_delivery table in spg_db: spg-api adds jobs, this worker takes them."""
from __future__ import annotations

import time
from contextlib import closing

from common import merchants, schema, trace
from common.crypto import hmac_sha256
from common.entity.payment import Payment
from common.entity.webhook_delivery import WebhookDelivery
from worker.boundary.webhook_gateway import WebhookGateway


class WebhookController:
    @staticmethod
    def deliver_due(now: float | None = None) -> int:
        """Deliver every webhook that is due. Returns how many the merchant accepted."""
        now = now or time.time()
        by_id = merchants.by_id()
        with closing(schema.connect()) as c:
            due = WebhookDelivery.find_due(c, now)
        sent = 0
        for job_id in due:
            with closing(schema.connect()) as c, c:
                job = WebhookDelivery.take_job(c, job_id)     # only one worker may take a job
                pay = Payment.find(c, job["payment_id"]) if job else None
            if not job or not pay:
                continue
            merchant = by_id[pay["merchant_id"]]
            arrows = trace.Arrows()
            ts = str(int(time.time()))
            sig = WebhookController.sign(merchant["webhook_secret"], ts, job["payload"], arrows)
            arrows.add(16, 4)
            ok, status = WebhookGateway.post(merchant["webhook_url"], job["payload"], ts, sig)
            arrows.add(16, 5)
            if ok:
                arrows.add(16, 6)
                arrows.add(16, 7)
            with closing(schema.connect()) as c, c:
                arrows.flush(c, job["payment_id"])
                if ok:
                    WebhookDelivery.mark_delivered(c, job, status)
                    sent += 1
                else:
                    WebhookDelivery.schedule_retry(c, job, status)
        return sent

    @staticmethod
    def sign(secret: bytes, timestamp: str, body: str, arrows: trace.Arrows | None = None) -> str:
        """sign(): HMAC-SHA256 over timestamp + '.' + body. Figure 16 step 3."""
        if arrows is not None:
            arrows.add(16, 3)
        return hmac_sha256(secret, timestamp.encode() + b"." + body.encode())
