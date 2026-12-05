"""Simulated Bank / Ledger Engine: plays the Simulated Acquirer and Simulated Bank (tech doc 7.5 and 7.6).

The tech doc's acquirer only returns approve or decline. This prototype goes further and keeps every
participant's account (simulated SGD) and moves double-entry money between them:

  authorise  -> HOLD: reserves funds on the payer (available balance drops, nothing moves)
  capture    -> LEDGER_TXN: debit payer, credit merchant (entries sum to zero)
  release    -> frees a hold; nothing moves
  refund     -> reverse LEDGER_TXN: debit merchant, credit payer

Every reply is signed with the bank's ECDSA P-256 key and echoes the caller's
nonce, so SPG can prove the reply is genuine and fresh. Only SPG's services may
call these endpoints (internal token header; mutual TLS in the full design).

It also serves the mock banking app (/app) used to scan and confirm PayNow QR
payments, which sends SPG an HMAC-signed callback.
"""
from __future__ import annotations

import json
import secrets
import sqlite3
import time
from contextlib import closing

import httpx
from fastapi import FastAPI, Header, HTTPException
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from common import config, emvqr
from common.crypto import canonical, ecdsa_sign, hmac_sha256
from common.headers import add_security_headers

config.ensure_keys()
BANK_KEY = config.private_key("bank_ecdsa_p256")
INTERNAL = config.secret("internal_token").hex()
CARD_KEY = config.secret("bank_card_key")
PAYNOW_SECRET = config.secret("paynow_bank_secret")
DB = config.DATA / "bank.db"

# Demo accounts and the test cards issued on them (amounts in cents).
SEED_ACCOUNTS = [
    (config.DEMO_MERCHANT_ACCOUNT, "merchant", config.DEMO_MERCHANT_NAME, 0),
    ("acct_cust_alice", "customer", "Alice Tan", 500_000),   # S$5,000
    ("acct_cust_bob", "customer", "Bob Lim", 5_000),          # S$50
    ("acct_cust_carol", "customer", "Carol Ng", 50_000),      # S$500 (card blocked by the bank)
    ("acct_cust_dan", "customer", "Dan Lee", 500),            # S$5
]
SEED_CARDS = [
    ("4242424242424242", "acct_cust_alice", "active"),
    ("5555555555554444", "acct_cust_bob", "active"),
    ("4000000000000002", "acct_cust_carol", "blocked"),
    ("4000000000009995", "acct_cust_dan", "active"),
]

app = FastAPI(title="Simulated Bank / Ledger Engine")
app.mount("/static", StaticFiles(directory=config.WEB), name="static")
add_security_headers(app, "frame-ancestors 'none'; base-uri 'none'; object-src 'none'")


# ================================================================== database
def db() -> sqlite3.Connection:
    c = sqlite3.connect(DB, timeout=10)
    c.row_factory = sqlite3.Row
    return c


def card_fp(pan: str) -> str:
    return hmac_sha256(CARD_KEY, pan.encode())


def seed(c: sqlite3.Connection) -> None:
    for t in ("ledger_entry", "ledger_txn", "hold", "card", "account"):
        c.execute(f"DELETE FROM {t}")
    c.executemany("INSERT INTO account VALUES (?,?,?,?,0,?)",
                  [(a, kind, name, bal, bal) for a, kind, name, bal in SEED_ACCOUNTS])
    c.executemany("INSERT INTO card VALUES (?,?,?,?)", [(card_fp(p), p[-4:], a, s) for p, a, s in SEED_CARDS])


with closing(db()) as _c:
    _c.executescript("""
    CREATE TABLE IF NOT EXISTS account (id TEXT PRIMARY KEY, kind TEXT, name TEXT, balance_cents INTEGER,
        reserved_cents INTEGER, opening_cents INTEGER);
    CREATE TABLE IF NOT EXISTS card (fingerprint TEXT PRIMARY KEY, last4 TEXT, account_id TEXT, status TEXT);
    CREATE TABLE IF NOT EXISTS hold (id TEXT PRIMARY KEY, payment_ref TEXT, account_id TEXT, amount_cents INTEGER,
        status TEXT, created_at REAL);
    CREATE TABLE IF NOT EXISTS ledger_txn (id TEXT PRIMARY KEY, payment_ref TEXT, type TEXT, ref_txn TEXT, created_at REAL);
    CREATE TABLE IF NOT EXISTS ledger_entry (id INTEGER PRIMARY KEY AUTOINCREMENT, txn_id TEXT, account_id TEXT,
        amount_cents INTEGER);
    """)
    if not _c.execute("SELECT 1 FROM account LIMIT 1").fetchone():
        seed(_c)
    _c.commit()


def require_internal(token: str) -> None:
    if not secrets.compare_digest(token or "", INTERNAL):
        raise HTTPException(401, "caller not trusted")


def signed(reply: dict) -> dict:
    reply["bank_time"] = int(time.time())
    return {"reply": reply, "signature": ecdsa_sign(BANK_KEY, canonical(reply)), "alg": "ECDSA-P256-SHA256"}


def post_txn(c: sqlite3.Connection, payment_ref: str, kind: str, debit: str, credit: str, amount: int,
             ref_txn: str | None = None) -> str:
    """One balanced money movement: two entries that sum to zero."""
    txn = "ltx_" + secrets.token_hex(6)
    c.execute("INSERT INTO ledger_txn VALUES (?,?,?,?,?)", (txn, payment_ref, kind, ref_txn, time.time()))
    c.executemany("INSERT INTO ledger_entry (txn_id, account_id, amount_cents) VALUES (?,?,?)",
                  [(txn, debit, -amount), (txn, credit, amount)])
    c.execute("UPDATE account SET balance_cents = balance_cents - ? WHERE id=?", (amount, debit))
    c.execute("UPDATE account SET balance_cents = balance_cents + ? WHERE id=?", (amount, credit))
    return txn


def card_expired(exp: str) -> bool | None:
    try:
        mm, yy = exp.split("/")
        mm, yy = int(mm), 2000 + int(yy)
        if not 1 <= mm <= 12:
            return None
    except ValueError:
        return None
    now = time.gmtime()
    return (yy, mm) < (now.tm_year, now.tm_mon)


# ================================================================== authorise = hold
class AuthoriseIn(BaseModel):
    payment_ref: str
    amount_cents: int
    currency: str
    nonce: str
    pan: str | None = None          # card payment (sent by spg-vault only)
    exp: str | None = None
    cvc: str | None = None
    account_id: str | None = None   # PayNow: payer's account, confirmed in the banking app


@app.post("/authorise")
def authorise(req: AuthoriseIn, x_internal_token: str = Header(default="")):
    require_internal(x_internal_token)
    base = {"payment_ref": req.payment_ref, "amount_cents": req.amount_cents, "currency": req.currency,
            "nonce": req.nonce, "hold_id": None, "account_id": None}

    def declined(reason: str, account: str | None = None):
        return signed({**base, "result": "declined", "reason": reason, "account_id": account})

    if req.currency != "SGD":
        return declined("currency_not_supported")
    with closing(db()) as c, c:
        c.execute("BEGIN IMMEDIATE")   # one payment at a time: no double-spending the same funds
        if req.pan:
            card = c.execute("SELECT * FROM card WHERE fingerprint=?", (card_fp(req.pan),)).fetchone()
            if not card:
                return declined("unknown_card")
            if card["status"] != "active":
                return declined("do_not_honour", card["account_id"])
            if not (req.cvc or "").isdigit() or len(req.cvc) not in (3, 4):
                return declined("invalid_cvc", card["account_id"])
            expired = card_expired(req.exp or "")
            if expired is None:
                return declined("invalid_expiry", card["account_id"])
            if expired:
                return declined("expired_card", card["account_id"])
            account_id = card["account_id"]
        elif req.account_id:
            account_id = req.account_id
        else:
            return declined("no_payment_instrument")

        acct = c.execute("SELECT * FROM account WHERE id=? AND kind='customer'", (account_id,)).fetchone()
        if not acct:
            return declined("unknown_account")
        if acct["balance_cents"] - acct["reserved_cents"] < req.amount_cents:
            return declined("insufficient_funds", account_id)
        hold_id = "hold_" + secrets.token_hex(6)
        c.execute("INSERT INTO hold VALUES (?,?,?,?, 'active', ?)",
                  (hold_id, req.payment_ref, account_id, req.amount_cents, time.time()))
        c.execute("UPDATE account SET reserved_cents = reserved_cents + ? WHERE id=?", (req.amount_cents, account_id))
    return signed({**base, "result": "authorised", "reason": None, "hold_id": hold_id, "account_id": account_id})


# ================================================================== capture / release / refund
class CaptureIn(BaseModel):
    hold_id: str
    merchant_account: str
    nonce: str


@app.post("/capture")
def capture(req: CaptureIn, x_internal_token: str = Header(default="")):
    require_internal(x_internal_token)
    with closing(db()) as c, c:
        c.execute("BEGIN IMMEDIATE")
        h = c.execute("SELECT * FROM hold WHERE id=?", (req.hold_id,)).fetchone()
        if not h or h["status"] != "active":
            return signed({"result": "error", "reason": "hold_not_active", "hold_id": req.hold_id, "nonce": req.nonce})
        if not c.execute("SELECT 1 FROM account WHERE id=? AND kind='merchant'", (req.merchant_account,)).fetchone():
            return signed({"result": "error", "reason": "unknown_merchant_account", "hold_id": req.hold_id,
                           "nonce": req.nonce})
        c.execute("UPDATE account SET reserved_cents = reserved_cents - ? WHERE id=?", (h["amount_cents"], h["account_id"]))
        txn = post_txn(c, h["payment_ref"], "capture", h["account_id"], req.merchant_account, h["amount_cents"])
        c.execute("UPDATE hold SET status='captured' WHERE id=?", (h["id"],))
    return signed({"result": "captured", "reason": None, "hold_id": h["id"], "ledger_txn": txn,
                   "amount_cents": h["amount_cents"], "payment_ref": h["payment_ref"], "nonce": req.nonce})


class ReleaseIn(BaseModel):
    hold_id: str
    nonce: str


@app.post("/release")
def release(req: ReleaseIn, x_internal_token: str = Header(default="")):
    require_internal(x_internal_token)
    with closing(db()) as c, c:
        c.execute("BEGIN IMMEDIATE")
        h = c.execute("SELECT * FROM hold WHERE id=?", (req.hold_id,)).fetchone()
        if not h or h["status"] != "active":
            return signed({"result": "error", "reason": "hold_not_active", "hold_id": req.hold_id, "nonce": req.nonce})
        c.execute("UPDATE account SET reserved_cents = reserved_cents - ? WHERE id=?", (h["amount_cents"], h["account_id"]))
        c.execute("UPDATE hold SET status='released' WHERE id=?", (h["id"],))
    return signed({"result": "released", "reason": None, "hold_id": h["id"], "amount_cents": h["amount_cents"],
                   "nonce": req.nonce})


class RefundIn(BaseModel):
    capture_txn: str
    amount_cents: int
    nonce: str


@app.post("/refund")
def refund(req: RefundIn, x_internal_token: str = Header(default="")):
    require_internal(x_internal_token)
    base = {"capture_txn": req.capture_txn, "amount_cents": req.amount_cents, "nonce": req.nonce}
    with closing(db()) as c, c:
        c.execute("BEGIN IMMEDIATE")
        t = c.execute("SELECT * FROM ledger_txn WHERE id=? AND type='capture'", (req.capture_txn,)).fetchone()
        if not t or req.amount_cents <= 0:
            return signed({**base, "result": "error", "reason": "invalid_refund"})
        entries = c.execute("SELECT * FROM ledger_entry WHERE txn_id=?", (t["id"],)).fetchall()
        payer = next(e for e in entries if e["amount_cents"] < 0)
        merchant = next(e for e in entries if e["amount_cents"] > 0)
        already = -(c.execute("SELECT COALESCE(SUM(e.amount_cents),0) FROM ledger_entry e JOIN ledger_txn x "
                              "ON e.txn_id=x.id WHERE x.ref_txn=? AND e.account_id=?",
                              (t["id"], merchant["account_id"])).fetchone()[0])
        if already + req.amount_cents > merchant["amount_cents"]:
            return signed({**base, "result": "error", "reason": "exceeds_captured_amount"})
        bal = c.execute("SELECT balance_cents FROM account WHERE id=?", (merchant["account_id"],)).fetchone()[0]
        if bal < req.amount_cents:
            return signed({**base, "result": "error", "reason": "merchant_insufficient_funds"})
        txn = post_txn(c, t["payment_ref"], "refund", merchant["account_id"], payer["account_id"], req.amount_cents,
                       ref_txn=t["id"])
    return signed({**base, "result": "refunded", "reason": None, "ledger_txn": txn})


# ================================================================== views for the security panel (internal)
def accounts(c: sqlite3.Connection) -> list[dict]:
    return [{"id": r["id"], "kind": r["kind"], "name": r["name"], "balance_cents": r["balance_cents"],
             "reserved_cents": r["reserved_cents"], "available_cents": r["balance_cents"] - r["reserved_cents"]}
            for r in c.execute("SELECT * FROM account ORDER BY kind DESC, id")]


@app.get("/accounts")
def list_accounts(x_internal_token: str = Header(default="")):
    require_internal(x_internal_token)
    with closing(db()) as c:
        return accounts(c)


@app.get("/ledger")
def ledger(x_internal_token: str = Header(default="")):
    require_internal(x_internal_token)
    with closing(db()) as c:
        txns = c.execute("SELECT * FROM ledger_txn ORDER BY created_at DESC LIMIT 15").fetchall()
        out = []
        for t in txns:
            es = c.execute("SELECT account_id, amount_cents FROM ledger_entry WHERE txn_id=?", (t["id"],)).fetchall()
            out.append({"id": t["id"], "type": t["type"], "payment_ref": t["payment_ref"],
                        "entries": [dict(e) for e in es]})
        unbalanced = c.execute("SELECT COUNT(*) FROM (SELECT txn_id FROM ledger_entry GROUP BY txn_id "
                               "HAVING SUM(amount_cents) != 0)").fetchone()[0]
        total, opening = c.execute("SELECT SUM(balance_cents), SUM(opening_cents) FROM account").fetchone()
        replay = c.execute("SELECT COUNT(*) FROM account a WHERE a.balance_cents != a.opening_cents + "
                           "(SELECT COALESCE(SUM(amount_cents),0) FROM ledger_entry WHERE account_id=a.id)").fetchone()[0]
    return {"txns": out, "check": {"unbalanced_txns": unbalanced, "total_cents": total, "opening_cents": opening,
                                   "accounts_not_matching_ledger": replay,
                                   "ok": unbalanced == 0 and total == opening and replay == 0}}


@app.post("/debug/tamper")
def tamper(x_internal_token: str = Header(default="")):
    """Security demo: add S$500 to Alice's balance directly in the database, bypassing the ledger."""
    require_internal(x_internal_token)
    with closing(db()) as c, c:
        c.execute("UPDATE account SET balance_cents = balance_cents + 50000 WHERE id='acct_cust_alice'")
    return {"ok": True}


@app.post("/debug/reset")
def reset(x_internal_token: str = Header(default="")):
    require_internal(x_internal_token)
    with closing(db()) as c, c:
        seed(c)
    return {"ok": True}


# ================================================================== mock banking app (PayNow QR)
@app.get("/app", response_class=HTMLResponse)
def bank_app_page():
    return (config.WEB / "bankapp.html").read_text(encoding="utf-8")


@app.get("/app/accounts")
def bank_app_accounts():
    """The banking app's 'logged-in' customers (demo: pick one)."""
    with closing(db()) as c:
        return [a for a in accounts(c) if a["kind"] == "customer"]


class ScanIn(BaseModel):
    payload: str


@app.post("/app/scan")
def bank_app_scan(s: ScanIn):
    try:
        return emvqr.parse(s.payload)
    except ValueError as e:
        raise HTTPException(400, str(e))


class PayIn(BaseModel):
    payload: str
    account_id: str


@app.post("/app/pay")
def bank_app_pay(p: PayIn):
    """Payer confirmed in the app: send SPG a signed callback. SPG then asks us to hold and capture."""
    try:
        qr = emvqr.parse(p.payload)
    except ValueError as e:
        raise HTTPException(400, str(e))
    if qr["expiry"] and qr["expiry"] < time.strftime("%Y%m%d"):
        raise HTTPException(400, "This QR code has expired")
    raw = json.dumps({"payment_ref": qr["reference"], "payer_account": p.account_id,
                      "amount_cents": qr["amount_cents"]}).encode()
    try:
        r = httpx.post(f"{config.API_ORIGIN}/v1/paynow/callback", content=raw, timeout=20,
                       headers={"Content-Type": "application/json",
                                "X-Bank-Signature": hmac_sha256(PAYNOW_SECRET, raw)})
    except httpx.HTTPError:
        raise HTTPException(502, "Could not reach SPG")
    if r.status_code >= 400:
        raise HTTPException(r.status_code, r.json().get("detail", "SPG refused the payment"))
    return r.json()


@app.get("/health")
def health():
    return {"ok": True}
