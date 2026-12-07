"""spg_db tables, named after the entity relationship diagram (tech doc 6.10, entity relationship diagrams, Figures 18 to 20).

PAYMENT, PAYMENT_EVENT, RISK_ASSESSMENT, RECEIPT, REFUND, REVIEW_CASE, WEBHOOK_DELIVERY and AUDIT_EVENT are the
tech doc's entities. Two small tables stand in for services the prototype does not run: `email_outbox` for the
mail server and `trace` for the per-payment step list shown on the outcome page. The webhook_delivery table also
plays the Redis queue that spg-api fills and spg-worker empties.
"""
from __future__ import annotations

import sqlite3
import time
from contextlib import closing

from common import config

SCHEMA_VERSION = 2

DDL = """
CREATE TABLE IF NOT EXISTS payment (
    id TEXT PRIMARY KEY, merchant_id TEXT, order_ref TEXT, amount_cents INTEGER, currency TEXT,
    payment_methods TEXT, method TEXT, state TEXT, card_token TEXT, card_last4 TEXT, brand TEXT,
    card_fingerprint TEXT, guest_email TEXT, auth_code TEXT, refunded_cents INTEGER,
    decline_reason TEXT, otp_hash TEXT, otp_tries INTEGER, idempotency_key TEXT, return_url TEXT,
    version INTEGER, integrity_mac TEXT, created_at REAL, expires_at REAL, state_deadline REAL, qr_expires_at REAL,
    UNIQUE (merchant_id, idempotency_key));
CREATE TABLE IF NOT EXISTS payment_event (
    id INTEGER PRIMARY KEY AUTOINCREMENT, payment_id TEXT, from_state TEXT, to_state TEXT, at REAL);
CREATE TABLE IF NOT EXISTS risk_assessment (
    id INTEGER PRIMARY KEY AUTOINCREMENT, payment_id TEXT, score INTEGER, band TEXT, reasons TEXT, model_version TEXT);
CREATE TABLE IF NOT EXISTS receipt (
    id TEXT PRIMARY KEY, payment_id TEXT UNIQUE, body TEXT, signature TEXT, key_id TEXT);
CREATE TABLE IF NOT EXISTS refund (
    id TEXT PRIMARY KEY, payment_id TEXT, merchant_id TEXT, amount_cents INTEGER, status TEXT, acquirer_ref TEXT,
    idempotency_key TEXT, created_at REAL, UNIQUE (merchant_id, idempotency_key));
CREATE TABLE IF NOT EXISTS review_case (
    id TEXT PRIMARY KEY, payment_id TEXT, analyst_id TEXT, decision TEXT, reason TEXT, opened_for TEXT,
    opened_at REAL, decided_at REAL);
CREATE TABLE IF NOT EXISTS webhook_delivery (
    id TEXT PRIMARY KEY, payment_id TEXT, event_type TEXT, payload TEXT, attempts INTEGER, last_status TEXT,
    next_try_at REAL, state TEXT, created_at REAL);
CREATE TABLE IF NOT EXISTS email_outbox (
    id INTEGER PRIMARY KEY AUTOINCREMENT, to_addr TEXT, subject TEXT, body TEXT, queued_at REAL, sent_at REAL);
CREATE TABLE IF NOT EXISTS trace (
    id INTEGER PRIMARY KEY AUTOINCREMENT, payment_id TEXT, at REAL, fig INTEGER, step INTEGER, line TEXT);
CREATE TABLE IF NOT EXISTS audit_event (
    seq INTEGER PRIMARY KEY AUTOINCREMENT, at REAL, actor TEXT, action TEXT, data TEXT, prev_hash TEXT, hash TEXT);
"""


def path():
    return config.DATA / "spg.db"


def connect() -> sqlite3.Connection:
    c = sqlite3.connect(path(), timeout=10)
    c.row_factory = sqlite3.Row
    return c


def init() -> None:
    """Create the tables. A database from an earlier version (different states and columns) is moved aside, not
    edited, so nothing is lost and no half-converted payment can fail its integrity check."""
    config.DATA.mkdir(exist_ok=True)
    p = path()
    if p.exists():
        with closing(sqlite3.connect(p)) as c:
            version = c.execute("PRAGMA user_version").fetchone()[0]
            has_payments = c.execute("SELECT 1 FROM sqlite_master WHERE name='payment'").fetchone()
        if has_payments and version < SCHEMA_VERSION:
            try:
                p.rename(p.with_name(f"spg.db.before-v{SCHEMA_VERSION}-{int(time.time())}"))
            except FileNotFoundError:   # another service started at the same moment and already moved it
                pass
    with closing(connect()) as c:
        c.executescript(DDL)
        c.execute(f"PRAGMA user_version={SCHEMA_VERSION}")
        c.commit()
