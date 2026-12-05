"""Simulated Acquirer and Simulated Bank (PayNow) (tech doc 7.5 and 7.6, Figures 20 and 21).

One process plays both roles the TD draws as separate boxes:

  Simulated Acquirer  POST /authorise   auth request {PAN, CVC, amount, nonce}
                                        -> {approved or declined, auth code, nonce} + ECDSA P-256 signature
                      POST /status      the final result of an earlier request (Figure 14, steps 8-9)
                      POST /refund      refund up to the authorised amount
  Simulated Bank      /app              the banking-app page: scan a PayNow QR, check CRC16/amount/expiry, confirm
                                        -> POST /callbacks/paynow to spg-api, signed with the bank's ECDSA key

It never charges a payment twice: a repeated /authorise for the same payment_ref returns the stored result.
Cards behave as set in common/config.py TEST_CARDS. A "late" card is decided at once but answered after the
timeout, which is how the prototype shows the UNKNOWN state: SPG sees no reply, then asks /status.

Only SPG's services may call the internal routes (an internal token header; mutual TLS in the full design).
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
from common.crypto import canonical, ecdsa_sign
from common.headers import add_security_headers

config.ensure_keys()
SIGNING_KEY = config.private_key("acquirer_ecdsa_p256")
INTERNAL = config.secret("internal_token").hex()
DB = config.DATA / "acquirer.db"

app = FastAPI(title="Simulated Acquirer / Simulated Bank")
app.mount("/static", StaticFiles(directory=config.WEB), name="static")
add_security_headers(app, "frame-ancestors 'none'; base-uri 'none'; object-src 'none'")


def db() -> sqlite3.Connection:
    c = sqlite3.connect(DB, timeout=10)
    c.row_factory = sqlite3.Row
    return c


with closing(db()) as _c:
    _c.execute("""CREATE TABLE IF NOT EXISTS auth (
        payment_ref TEXT PRIMARY KEY, source TEXT, amount_cents INTEGER, currency TEXT, result TEXT, reason TEXT,
        auth_code TEXT, refunded_cents INTEGER, at REAL)""")
    _c.commit()


def require_internal(token: str) -> None:
    if not secrets.compare_digest(token or "", INTERNAL):
        raise HTTPException(401, "caller not trusted")


def signed(reply: dict) -> dict:
    reply["acquirer_time"] = int(time.time())
    return {"reply": reply, "signature": ecdsa_sign(SIGNING_KEY, canonical(reply)), "alg": "ECDSA-P256-SHA256"}


def card_expired(exp: str) -> bool | None:
    """True if expired, False if valid, None if not a valid MM/YY."""
    try:
        mm, yy = exp.split("/")
        mm, yy = int(mm), 2000 + int(yy)
        if not 1 <= mm <= 12:
            return None
    except ValueError:
        return None
    now = time.gmtime()
    return (yy, mm) < (now.tm_year, now.tm_mon)


# ================================================================== authorise
class AuthoriseIn(BaseModel):
    payment_ref: str
    amount_cents: int
    currency: str
    nonce: str
    pan: str
    exp: str
    cvc: str | None = None    # None when the CVC is no longer held: a later, stored-credential authorisation


def decide(req: AuthoriseIn) -> tuple[str, str | None, str | None, dict]:
    """(result, reason, auth_code, card spec) for a new request."""
    spec = config.TEST_CARDS.get(req.pan)
    if req.currency != "SGD":
        return "declined", "currency_not_supported", None, spec or {}
    if not spec:
        return "declined", "unknown_card", None, {}
    if req.cvc is not None and not (req.cvc.isdigit() and len(req.cvc) in (3, 4)):
        return "declined", "invalid_cvc", None, spec
    expired = card_expired(req.exp)
    if expired is None:
        return "declined", "invalid_expiry", None, spec
    if expired:
        return "declined", "expired_card", None, spec
    if spec["mode"] == "decline":
        return "declined", spec["reason"], None, spec
    if "limit_cents" in spec and req.amount_cents > spec["limit_cents"]:
        return "declined", "insufficient_funds", None, spec
    return "approved", None, secrets.token_hex(3).upper(), spec


@app.post("/authorise")
def authorise(req: AuthoriseIn, x_internal_token: str = Header(default="")):
    require_internal(x_internal_token)
    base = {"payment_ref": req.payment_ref, "amount_cents": req.amount_cents, "currency": req.currency,
            "nonce": req.nonce}
    with closing(db()) as c, c:
        c.execute("BEGIN IMMEDIATE")
        old = c.execute("SELECT * FROM auth WHERE payment_ref=?", (req.payment_ref,)).fetchone()
        if old:   # the same request again: the stored answer, never a second authorisation
            return signed({**base, "amount_cents": old["amount_cents"], "result": old["result"],
                           "reason": old["reason"], "auth_code": old["auth_code"], "repeat": True})
        result, reason, code, spec = decide(req)
        c.execute("INSERT INTO auth VALUES (?,?,?,?,?,?,?,0,?)",
                  (req.payment_ref, "card", req.amount_cents, req.currency, result, reason, code, time.time()))
    reply = signed({**base, "result": result, "reason": reason, "auth_code": code})
    if spec.get("late"):
        time.sleep(config.LATE_REPLY_SECONDS)   # the answer is stored above; SPG will not wait for it
    return reply


class StatusIn(BaseModel):
    payment_ref: str
    nonce: str


@app.post("/status")
def status(req: StatusIn, x_internal_token: str = Header(default="")):
    """The final result of an earlier authorisation (Figure 14, steps 8-9). Read-only."""
    require_internal(x_internal_token)
    with closing(db()) as c:
        row = c.execute("SELECT * FROM auth WHERE payment_ref=?", (req.payment_ref,)).fetchone()
    base = {"payment_ref": req.payment_ref, "nonce": req.nonce}
    if not row:
        return signed({**base, "result": "not_found", "reason": None, "auth_code": None})
    return signed({**base, "amount_cents": row["amount_cents"], "result": row["result"], "reason": row["reason"],
                   "auth_code": row["auth_code"]})


class RefundIn(BaseModel):
    payment_ref: str
    amount_cents: int
    nonce: str


@app.post("/refund")
def refund(req: RefundIn, x_internal_token: str = Header(default="")):
    require_internal(x_internal_token)
    base = {"payment_ref": req.payment_ref, "amount_cents": req.amount_cents, "nonce": req.nonce}
    with closing(db()) as c, c:
        c.execute("BEGIN IMMEDIATE")
        row = c.execute("SELECT * FROM auth WHERE payment_ref=? AND result='approved'", (req.payment_ref,)).fetchone()
        if not row or req.amount_cents <= 0:
            return signed({**base, "result": "error", "reason": "invalid_refund"})
        if row["refunded_cents"] + req.amount_cents > row["amount_cents"]:
            return signed({**base, "result": "error", "reason": "exceeds_authorised_amount"})
        c.execute("UPDATE auth SET refunded_cents = refunded_cents + ? WHERE payment_ref=?",
                  (req.amount_cents, req.payment_ref))
    return signed({**base, "result": "refunded", "reason": None, "refund_ref": "rfa_" + secrets.token_hex(4)})


# ================================================================== views for the security panel (internal)
@app.get("/debug/auths")
def auths(x_internal_token: str = Header(default="")):
    require_internal(x_internal_token)
    with closing(db()) as c:
        return [dict(r) for r in c.execute("SELECT * FROM auth ORDER BY at DESC LIMIT 15")]


@app.post("/debug/reset")
def reset(x_internal_token: str = Header(default="")):
    require_internal(x_internal_token)
    with closing(db()) as c, c:
        c.execute("DELETE FROM auth")
    return {"ok": True}


# ================================================================== Simulated Bank: the banking-app page (PayNow QR)
@app.get("/app", response_class=HTMLResponse)
def bank_app_page():
    return (config.WEB / "bankapp.html").read_text(encoding="utf-8")


class ScanIn(BaseModel):
    payload: str


@app.post("/app/scan")
def bank_app_scan(s: ScanIn):
    """Figure 21 step 9: check CRC16, amount and expiry, and show the payer what they are about to pay."""
    try:
        qr = emvqr.parse(s.payload)
    except ValueError as e:
        raise HTTPException(400, str(e))
    if qr["expiry"] and qr["expiry"] < time.strftime("%Y%m%d"):
        raise HTTPException(400, "This QR code has expired")
    return qr


@app.post("/app/pay")
def bank_app_pay(s: ScanIn):
    """The payer confirmed: send SPG the signed callback (Figure 21 step 10)."""
    qr = bank_app_scan(s)
    txn = "btx_" + secrets.token_hex(5)
    raw = json.dumps({"ref": qr["reference"], "amount_cents": qr["amount_cents"], "bank_txn_id": txn},
                     sort_keys=True).encode()
    try:
        r = httpx.post(f"{config.API_ORIGIN}/callbacks/paynow", content=raw, timeout=20,
                       headers={"Content-Type": "application/json", "Bank-Signature": ecdsa_sign(SIGNING_KEY, raw)})
    except httpx.HTTPError:
        raise HTTPException(502, "Could not reach SPG")
    if r.status_code >= 400:
        err = r.json().get("error", {}) if r.headers.get("content-type", "").startswith("application/json") else {}
        raise HTTPException(r.status_code, err.get("message", "SPG refused the payment"))
    with closing(db()) as c, c:   # the bank now has the payment on record, so it can answer /status and /refund
        c.execute("INSERT OR IGNORE INTO auth VALUES (?,?,?,?,?,?,?,0,?)",
                  (qr["reference"].split(".")[0], "paynow", qr["amount_cents"], "SGD", "approved", None, txn,
                   time.time()))
    return r.json()


@app.get("/health")
def health():
    return {"ok": True}
