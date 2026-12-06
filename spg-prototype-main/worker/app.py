"""spg-worker: webhooks, email and reconciliation (tech doc 6.3, 7.11.7, Figure 14).

It runs separately from spg-api and does three jobs:

  Webhooks   take job -> sign timestamp + body (HMAC-SHA256) -> POST with the SPG-Signature header
             2xx: mark delivered.  Error or timeout: retry with back-off (1m, 5m, 30m, 2h, 6h), then flag it failed.
  Email      sends what spg-api queued (receipts). The development mail catcher is the /dev/inbox page.
  Reconcile  for payments UNKNOWN for more than a minute: ask the Simulated Acquirer for the final result, then tell
             spg-api to move the payment UNKNOWN to SUCCEEDED / FAILED. A payment is never submitted again.

The queue the TD draws as Redis is the webhook_delivery table in spg_db: spg-api adds jobs, this worker takes them.
Run it with `python -m worker.app` (run.py starts it with the other services).
"""
from __future__ import annotations

import json
import logging
import secrets
import time
from contextlib import closing

import httpx

from common import acquirer_reply, config, flows, merchants, schema
from common.crypto import hmac_sha256

log = logging.getLogger("spg-worker")

config.ensure_keys()
schema.init()
INTERNAL = config.secret("internal_token").hex()
ACQUIRER_PUB = config.public_key("acquirer_ecdsa_p256")
MERCHANT_BY_ID = merchants.by_id()
_last_status_try: dict[str, float] = {}   # payment id -> when the acquirer was last asked (do not ask every tick)


def tr(c, pid: str, fig: int, step: int, **values) -> None:
    """Record that arrow `step` of Figure `fig` happened for this payment (same step list spg-api writes)."""
    if c.execute("SELECT 1 FROM trace WHERE payment_id=? AND fig=? AND step=?", (pid, fig, step)).fetchone():
        return
    c.execute("INSERT INTO trace (payment_id, at, fig, step, line) VALUES (?,?,?,?,?)",
              (pid, time.time(), fig, step, flows.text(fig, step, **values)))


# ------------------------------------------------------------------ webhooks (Figure 14 steps 2-7)
def deliver_webhooks(now: float | None = None) -> int:
    now = now or time.time()
    with closing(schema.connect()) as c:
        due = c.execute("SELECT id FROM webhook_delivery WHERE state='pending' AND next_try_at<=? "
                        "ORDER BY created_at LIMIT 20", (now,)).fetchall()
    sent = 0
    for row in due:
        with closing(schema.connect()) as c, c:
            # take job: only one worker may take a job (the UPDATE succeeds for one caller only)
            took = c.execute("UPDATE webhook_delivery SET state='sending' WHERE id=? AND state='pending'", (row["id"],)).rowcount
            job = c.execute("SELECT * FROM webhook_delivery WHERE id=?", (row["id"],)).fetchone() if took else None
            pay = c.execute("SELECT merchant_id, method FROM payment WHERE id=?", (job["payment_id"],)).fetchone() if job else None
            if not job or not pay:
                continue
            tr(c, job["payment_id"], 14, 2)
        merchant = MERCHANT_BY_ID[pay["merchant_id"]]
        ts = str(int(time.time()))
        body = job["payload"]
        sig = hmac_sha256(merchant["webhook_secret"], ts.encode() + b"." + body.encode())   # sign timestamp + body
        try:
            r = httpx.post(merchant["webhook_url"], content=body, timeout=5,
                           headers={"Content-Type": "application/json", "SPG-Timestamp": ts, "SPG-Signature": sig})
            ok, status = r.status_code < 300, str(r.status_code)
        except httpx.HTTPError:
            ok, status = False, "unreachable"
        with closing(schema.connect()) as c, c:
            pid, attempts = job["payment_id"], job["attempts"] + 1
            tr(c, pid, 14, 3)
            tr(c, pid, 14, 4)
            if ok:
                c.execute("UPDATE webhook_delivery SET state='delivered', attempts=?, last_status=? WHERE id=?",
                          (attempts, status, job["id"]))
                tr(c, pid, 14, 5)
                tr(c, pid, 14, 6)
                if job["event_type"] == "payment.succeeded":   # the same POST is drawn on Figures 10 and 21
                    if pay["method"] == "paynow":
                        tr(c, pid, 21, 15)
                    else:
                        tr(c, pid, 10, 20)
                        tr(c, pid, 10, 21)
                sent += 1
            elif attempts <= len(config.WEBHOOK_BACKOFF):    # retry with back-off (1m, 5m, 30m, 2h, 6h)
                wait = config.WEBHOOK_BACKOFF[attempts - 1]
                c.execute("UPDATE webhook_delivery SET state='pending', attempts=?, last_status=?, next_try_at=? WHERE id=?",
                          (attempts, status, time.time() + wait, job["id"]))
                tr(c, pid, 14, 7)
            else:
                c.execute("UPDATE webhook_delivery SET state='failed', attempts=?, last_status=? WHERE id=?",
                          (attempts, status, job["id"]))
                tr(c, pid, 14, 7)
    return sent


# ------------------------------------------------------------------ email
def send_emails() -> int:
    """Marks queued emails as sent. In this prototype 'sending' means they appear in the dev inbox."""
    with closing(schema.connect()) as c, c:
        n = c.execute("UPDATE email_outbox SET sent_at=? WHERE sent_at IS NULL", (time.time(),)).rowcount
    return n


# ------------------------------------------------------------------ reconciliation (Figure 14 steps 8-10)
def reconcile_unknown(now: float | None = None) -> int:
    now = now or time.time()
    with closing(schema.connect()) as c:
        due = c.execute("SELECT id FROM payment WHERE state='UNKNOWN' AND state_deadline<=?", (now,)).fetchall()
    done = 0
    for row in due:
        pid = row["id"]
        if now - _last_status_try.get(pid, 0) < 5:
            continue
        _last_status_try[pid] = now
        nonce = secrets.token_hex(16)
        try:   # status of payments UNKNOWN > 1 min  ->  final result
            r = httpx.post(f"{config.ACQUIRER_URL}/status", headers={"X-Internal-Token": INTERNAL}, timeout=10,
                           json={"payment_ref": pid, "nonce": nonce})
            reply = acquirer_reply.verify(ACQUIRER_PUB, r.json(), nonce)
        except (httpx.HTTPError, ValueError):
            reply = None
        if not reply or reply.get("payment_ref") != pid:
            continue   # no genuine answer yet: stay UNKNOWN and ask again later
        with closing(schema.connect()) as c, c:
            tr(c, pid, 14, 8)
            tr(c, pid, 14, 9)
        try:
            r = httpx.post(f"{config.API_ORIGIN}/internal/payments/{pid}/reconcile", timeout=20,
                           headers={"X-Internal-Token": INTERNAL},
                           json={"result": reply["result"], "auth_code": reply.get("auth_code"),
                                 "reason": reply.get("reason")})
            done += r.status_code == 200
        except httpx.HTTPError:
            pass
    return done


def tick() -> dict:
    """One pass over all three jobs (the loop below calls this; tests call it directly)."""
    return {"webhooks": deliver_webhooks(), "emails": send_emails(), "reconciled": reconcile_unknown()}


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
