"""The Simulated Acquirer's and Simulated Bank's own records (data/acquirer.db). Outside SPG: SPG's classes cannot
open this database. The `auth` table has one row per payment the acquirer or the bank has on record."""
from __future__ import annotations

import sqlite3
import time
from contextlib import closing

from common import config

DB = config.DATA / "acquirer.db"


def db() -> sqlite3.Connection:
    c = sqlite3.connect(DB, timeout=10)
    c.row_factory = sqlite3.Row
    return c


def init() -> None:
    with closing(db()) as c:
        c.execute("""CREATE TABLE IF NOT EXISTS auth (
            payment_ref TEXT PRIMARY KEY, source TEXT, amount_cents INTEGER, currency TEXT, result TEXT, reason TEXT,
            auth_code TEXT, refunded_cents INTEGER, at REAL)""")
        c.commit()


def record_paynow(payment_ref: str, amount_cents: int, bank_txn_id: str) -> None:
    """The bank now has the payment on record, so it can answer /status and /refund."""
    with closing(db()) as c, c:
        c.execute("INSERT OR IGNORE INTO auth VALUES (?,?,?,?,?,?,?,0,?)",
                  (payment_ref, "paynow", amount_cents, "SGD", "approved", None, bank_txn_id, time.time()))
