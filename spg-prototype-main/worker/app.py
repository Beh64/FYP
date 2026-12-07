"""spg-worker: webhooks, email and reconciliation (tech doc 6.3, Figure 16).

It runs separately from spg-api and does three jobs; the classes are in worker/:

  Webhooks   WebhookController (worker/controller/webhook_controller.py) delivers through WebhookGateway
  Email      sends what spg-api queued (receipts). The development mail catcher is the /dev/inbox page.
  Reconcile  ReconciliationController (worker/controller/reconciliation_controller.py): for payments UNKNOWN for more
             than a minute, ask the Simulated Acquirer for the final result, then tell spg-api to move the payment
             UNKNOWN to SUCCEEDED / FAILED. A payment is never submitted again.

Run it with `python -m worker.app` (run.py starts it with the other services).
"""
from __future__ import annotations

import logging
import time
from contextlib import closing

from common import config, mail_outbox, schema
from worker.controller.reconciliation_controller import ReconciliationController
from worker.controller.webhook_controller import WebhookController

log = logging.getLogger("spg-worker")

config.ensure_keys()
schema.init()


def send_emails() -> int:
    """Marks queued emails as sent. In this prototype 'sending' means they appear in the dev inbox."""
    with closing(schema.connect()) as c, c:
        return mail_outbox.mark_all_sent(c)


def tick() -> dict:
    """One pass over all three jobs (the loop below calls this; tests call it directly)."""
    return {"webhooks": WebhookController.deliver_due(), "emails": send_emails(),
            "reconciled": ReconciliationController.reconcile_unknown()}


def main() -> None:
    logging.basicConfig(level=logging.WARNING)
    while True:
        try:
            tick()
        except Exception:   # one bad pass must not stop the worker
            log.exception("worker pass failed")
        time.sleep(config.WORKER_POLL_SECONDS)


if __name__ == "__main__":
    main()
