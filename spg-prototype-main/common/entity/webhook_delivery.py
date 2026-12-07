"""WEBHOOK_DELIVERY: one webhook to a merchant and its delivery attempts (tech doc 6.10).

The table is also the queue the TD draws as Redis: spg-api adds rows, spg-worker takes them.
"""
from __future__ import annotations

import json
import sqlite3
import time
import uuid

from common import config, trace
from common.timefmt import now_iso


class WebhookDelivery:
    @staticmethod
    def create(c: sqlite3.Connection, p: dict, event_type: str) -> None:
        """Queue a webhook about payment `p` for spg-worker. Figure 16 step 1 is the payment.succeeded one."""
        payload = {"id": "evt_" + uuid.uuid4().hex[:12], "type": event_type, "created": now_iso(),
                   "data": {"payment_id": p["id"], "order_ref": p["order_ref"], "state": p["state"],
                            "amount_cents": p["amount_cents"], "refunded_cents": p["refunded_cents"],
                            "currency": p["currency"]}}
        c.execute("INSERT INTO webhook_delivery VALUES (?,?,?,?,?,?,?,?,?)",
                  (payload["id"], p["id"], event_type, json.dumps(payload, sort_keys=True), 0, None, time.time(),
                   "pending", time.time()))
        if event_type == "payment.succeeded":
            trace.record(c, p["id"], 16, 1)

    @staticmethod
    def find_due(c: sqlite3.Connection, now: float, limit: int = 20) -> list[str]:
        rows = c.execute("SELECT id FROM webhook_delivery WHERE state='pending' AND next_try_at<=? "
                         "ORDER BY created_at LIMIT ?", (now, limit)).fetchall()
        return [r["id"] for r in rows]

    @staticmethod
    def take_job(c: sqlite3.Connection, job_id: str) -> dict | None:
        """Only one worker may take a job: the UPDATE succeeds for one caller only. Figure 16 step 2."""
        took = c.execute("UPDATE webhook_delivery SET state='sending' WHERE id=? AND state='pending'", (job_id,)).rowcount
        if not took:
            return None
        job = dict(c.execute("SELECT * FROM webhook_delivery WHERE id=?", (job_id,)).fetchone())
        trace.record(c, job["payment_id"], 16, 2)
        return job

    @staticmethod
    def mark_delivered(c: sqlite3.Connection, job: dict, status: str) -> None:
        c.execute("UPDATE webhook_delivery SET state='delivered', attempts=?, last_status=? WHERE id=?",
                  (job["attempts"] + 1, status, job["id"]))
        trace.record(c, job["payment_id"], 16, 8)

    @staticmethod
    def schedule_retry(c: sqlite3.Connection, job: dict, status: str) -> bool:
        """No 200: retry with back-off (1 min, 5 min, 30 min, 2 h, 6 h), then flag the delivery failed.
        Returns True when a retry was scheduled, False when the retries are used up."""
        attempts = job["attempts"] + 1
        if attempts <= len(config.WEBHOOK_BACKOFF):
            wait = config.WEBHOOK_BACKOFF[attempts - 1]
            c.execute("UPDATE webhook_delivery SET state='pending', attempts=?, last_status=?, next_try_at=? WHERE id=?",
                      (attempts, status, time.time() + wait, job["id"]))
            trace.record(c, job["payment_id"], 16, 9)
            return True
        c.execute("UPDATE webhook_delivery SET state='failed', attempts=?, last_status=? WHERE id=?",
                  (attempts, status, job["id"]))
        return False

    @staticmethod
    def recent(c: sqlite3.Connection, limit: int = 8) -> list[dict]:
        """For the security panel (the payload is left out)."""
        return [dict(r) | {"payload": None} for r in c.execute(
            "SELECT id, payment_id, event_type, attempts, last_status, state FROM webhook_delivery "
            "ORDER BY created_at DESC LIMIT ?", (limit,)).fetchall()]

    @staticmethod
    def delete_all(c: sqlite3.Connection) -> None:
        c.execute("DELETE FROM webhook_delivery")
