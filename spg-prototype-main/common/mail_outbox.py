"""The mail system the prototype stands in for (the TD's Mailpit): the email_outbox table.

spg-api queues mail through EmailGateway; spg-worker marks queued mail as sent; the dev inbox page lists it.
This is infrastructure, not one of the TD's entities, so it is a module of functions and not an entity class.
"""
from __future__ import annotations

import sqlite3
import time


def queue(c: sqlite3.Connection, to: str | None, subject: str, body: str, sent: bool = False) -> None:
    if not to:
        return
    c.execute("INSERT INTO email_outbox (to_addr, subject, body, queued_at, sent_at) VALUES (?,?,?,?,?)",
              (to, subject, body, time.time(), time.time() if sent else None))


def mark_all_sent(c: sqlite3.Connection) -> int:
    return c.execute("UPDATE email_outbox SET sent_at=? WHERE sent_at IS NULL", (time.time(),)).rowcount


def recent(c: sqlite3.Connection, limit: int = 20) -> list[dict]:
    return [dict(r) for r in c.execute("SELECT * FROM email_outbox ORDER BY id DESC LIMIT ?", (limit,))]


def clear(c: sqlite3.Connection) -> None:
    c.execute("DELETE FROM email_outbox")
