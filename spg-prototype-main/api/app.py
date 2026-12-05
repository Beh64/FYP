"""spg-api: payment service, PayNow, refunds, reviews, receipts, webhooks and the audit log.

Follows the Technical Documentation: state machine (6.7), sequences (6.9), security design (6.11), fraud
engine (6.12), API (6.13) and secure payment design (7):
  * POST /v1/payments                 merchant creates a payment (API key + HMAC + Idempotency-Key)
  * POST /v1/payments/{id}/card       tokenised card -> bank HOLD -> fraud score -> capture / step-up / held / block
  * POST /v1/payments/{id}/stepup     second factor for a step-up payment
  * POST /v1/paynow/{id}/qr           SGQR / EMVCo PayNow QR
  * POST /v1/paynow/callback          HMAC-signed callback from the mock banking app
  * POST /v1/auth/login, /v1/auth/mfa analyst sign-in: Argon2id password, then TOTP (api/staff.py)
  * POST /v1/reviews/{id}/decision    fraud analyst approve (capture) / reject (release); needs that sign-in
  * POST /v1/refunds                  reverse transfer (merchant-signed, idempotent)
  * GET  /v1/payments/{id}            server-confirmed status (merchant-signed)
  * outbound webhooks                 Ed25519-signed events to the merchant

spg-api never sees a card number. Every reply from the Simulated Bank is checked
(ECDSA signature + nonce) before money is treated as held or moved. Every payment
row carries an HMAC checksum, and every change is appended to a SHA-256 hash chain.
"""
from __future__ import annotations

import hashlib
import json
import logging
import secrets
import sqlite3
import threading
import time
import uuid
from contextlib import asynccontextmanager, closing
from datetime import datetime, timezone

import httpx
import segno
from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from starlette.concurrency import run_in_threadpool

from api import fraud, staff
from common import bank_reply, config, emvqr
from common.crypto import (b64, canonical, ed25519_sign, ed25519_verify, hmac_ok, hmac_sha256, sha256_hex,
                           unb64)
from common.headers import add_security_headers

log = logging.getLogger("spg-api")

config.ensure_keys()
SESSION_KEY = config.secret("session_key")
INTEGRITY_KEY = config.secret("integrity_key")
INTERNAL = config.secret("internal_token").hex()
PAYNOW_SECRET = config.secret("paynow_bank_secret")
SIGNING_KEY = config.private_key("receipt_ed25519")      # Ed25519: receipts and webhooks
SIGNING_PUB = config.public_key("receipt_ed25519")
SIGNING_KID = config.key_ids()["receipt"]
BANK_PUB = config.public_key("bank_ecdsa_p256")
# In the full design merchant secrets are stored encrypted in the database.
MERCHANTS = {config.DEMO_API_KEY: {"id": config.DEMO_MERCHANT_ID, "name": config.DEMO_MERCHANT_NAME,
                                   "secret": config.secret("merchant_secret"),
                                   "account": config.DEMO_MERCHANT_ACCOUNT,
                                   "webhook_url": f"{config.API_ORIGIN}/demo/webhook"}}
MERCHANT_BY_ID = {m["id"]: m for m in MERCHANTS.values()}
DB = config.DATA / "spg.db"
SESSION_MINUTES = 30
QR_MINUTES = 10
SIGNATURE_WINDOW = 300
OTP_TRIES = 3

# How long a payment may sit in a state before the sweeper acts on it (tech doc 6.7: step-up code 5 minutes).
# 'authorised' is only ever a moment long: a payment still there after two minutes was interrupted.
STATE_SECONDS = {"authorised": 120, "requires_action": 300, "held": config.HELD_REVIEW_HOURS * 3600}


@asynccontextmanager
async def lifespan(_app: FastAPI):
    """Runs the sweeper in the background while the service is up."""
    stop = threading.Event()

    def loop() -> None:
        while not stop.wait(config.SWEEP_SECONDS):
            try:
                sweep_once()
            except Exception:   # a failed sweep must never take the service down; the next one retries
                log.exception("sweeper failed")

    threading.Thread(target=loop, name="sweeper", daemon=True).start()
    yield
    stop.set()


app = FastAPI(title="spg-api", lifespan=lifespan,
              description="SPG prototype payment API (see Technical Documentation Sections 6.13 and 7)")
app.mount("/static", StaticFiles(directory=config.WEB), name="static")
# The checkout page may frame only the vault; nothing may frame our pages.
add_security_headers(app, f"frame-ancestors 'none'; frame-src {config.VAULT_ORIGIN}; base-uri 'none'; object-src 'none'")


def demo_only() -> None:
    """Routes that exist only for the demo answer 404 when SPG_DEMO_MODE=0."""
    if not config.DEMO_MODE:
        raise HTTPException(404, "Not found")


DEMO = {"dependencies": [Depends(demo_only)], "include_in_schema": config.DEMO_MODE}


# ================================================================== database
def db() -> sqlite3.Connection:
    c = sqlite3.connect(DB, timeout=10)
    c.row_factory = sqlite3.Row
    return c


with closing(db()) as _c:
    _c.executescript("""
    CREATE TABLE IF NOT EXISTS payment (
        id TEXT PRIMARY KEY, merchant_id TEXT, order_ref TEXT, amount_cents INTEGER, currency TEXT,
        methods TEXT, method TEXT, status TEXT, card_token TEXT, last4 TEXT, brand TEXT, card_fingerprint TEXT,
        payer_account TEXT, hold_id TEXT, capture_txn TEXT, refunded_cents INTEGER,
        risk_score INTEGER, risk_band TEXT, risk_reasons TEXT, decline_reason TEXT,
        otp_hash TEXT, otp_tries INTEGER, idempotency_key TEXT, return_url TEXT,
        version INTEGER, integrity_mac TEXT, created_at REAL, expires_at REAL,
        trace TEXT, receipt TEXT, receipt_sig TEXT,
        state_deadline REAL,
        UNIQUE (merchant_id, idempotency_key));
    CREATE TABLE IF NOT EXISTS refund (
        id TEXT PRIMARY KEY, payment_id TEXT, merchant_id TEXT, amount_cents INTEGER, ledger_txn TEXT,
        idempotency_key TEXT, created_at REAL, UNIQUE (merchant_id, idempotency_key));
    CREATE TABLE IF NOT EXISTS webhook (
        id TEXT PRIMARY KEY, payment_id TEXT, event TEXT, payload TEXT, signature TEXT, status TEXT, at REAL);
    CREATE TABLE IF NOT EXISTS audit_event (
        seq INTEGER PRIMARY KEY AUTOINCREMENT, at REAL, actor TEXT, action TEXT, data TEXT,
        prev_hash TEXT, hash TEXT);
    """)
    # A data/ folder made by an earlier version has no state_deadline column: add it instead of failing.
    if "state_deadline" not in [r[1] for r in _c.execute("PRAGMA table_info(payment)")]:
        _c.execute("ALTER TABLE payment ADD COLUMN state_deadline REAL")
    _c.commit()


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# ================================================================== audit log (SHA-256 hash chain)
GENESIS = "0" * 64


def audit_hash(prev_hash: str, at: float, actor: str, action: str, data: dict) -> str:
    return sha256_hex(prev_hash.encode() + canonical({"at": at, "actor": actor, "action": action, "data": data}))


def audit(c: sqlite3.Connection, actor: str, action: str, data: dict) -> None:
    last = c.execute("SELECT hash FROM audit_event ORDER BY seq DESC LIMIT 1").fetchone()
    prev = last["hash"] if last else GENESIS
    at = round(time.time(), 3)
    c.execute("INSERT INTO audit_event (at,actor,action,data,prev_hash,hash) VALUES (?,?,?,?,?,?)",
              (at, actor, action, json.dumps(data, sort_keys=True), prev, audit_hash(prev, at, actor, action, data)))


def verify_chain(c: sqlite3.Connection) -> dict:
    prev = GENESIS
    rows = c.execute("SELECT * FROM audit_event ORDER BY seq").fetchall()
    for r in rows:
        if r["prev_hash"] != prev or r["hash"] != audit_hash(prev, r["at"], r["actor"], r["action"], json.loads(r["data"])):
            return {"ok": False, "entries": len(rows), "first_broken_seq": r["seq"]}
        prev = r["hash"]
    return {"ok": True, "entries": len(rows), "first_broken_seq": None}


# Back-office sign-in (Argon2id + TOTP, sessions, lockout). Its events go into the same audit chain.
staff_router, require_analyst, current_staff = staff.setup(db, audit)
app.include_router(staff_router)


# ================================================================== payment checksum + state machine
MAC_FIELDS = ("id", "merchant_id", "amount_cents", "currency", "method", "status", "payer_account", "hold_id",
              "capture_txn", "refunded_cents", "version")


def payment_mac(p) -> str:
    return hmac_sha256(INTEGRITY_KEY, canonical({k: p[k] for k in MAC_FIELDS}))


def mac_ok(p) -> bool:
    return hmac_ok(INTEGRITY_KEY, canonical({k: p[k] for k in MAC_FIELDS}), p["integrity_mac"])


def load(c: sqlite3.Connection, pid: str) -> dict:
    row = c.execute("SELECT * FROM payment WHERE id=?", (pid,)).fetchone()
    if not row:
        raise HTTPException(404, "payment not found")
    p = dict(row)
    if not mac_ok(p):
        audit(c, "system", "integrity.alert", {"payment_id": pid})
        c.commit()
        raise HTTPException(409, "Payment record failed its integrity check (possible tampering). Action refused.")
    return p


# Tech doc 6.7 (the prototype splits SUCCEEDED into captured -> settled and has no UNKNOWN state yet).
ALLOWED = {
    "created": {"authorised", "declined", "expired"},
    "authorised": {"captured", "requires_action", "held", "blocked"},
    "requires_action": {"captured", "blocked"},
    "held": {"captured", "blocked", "expired"},
    "captured": {"settled"},
    "settled": {"refunded"},
}


def save(c: sqlite3.Connection, p: dict, status: str | None = None, actor: str = "system", **fields) -> dict:
    """Write changes with a new version and checksum; a status change must be allowed and is audited."""
    if status and status != p["status"]:
        if status not in ALLOWED.get(p["status"], set()):
            raise HTTPException(409, f"Illegal state change {p['status']} -> {status}")
        fields["status"] = status
        # when the sweeper may step in if nothing else has moved this payment on (None = never)
        fields["state_deadline"] = time.time() + STATE_SECONDS[status] if status in STATE_SECONDS else None
    p.update(fields, version=p["version"] + 1)
    p["integrity_mac"] = payment_mac(p)
    cols = [*fields, "version", "integrity_mac"]
    c.execute(f"UPDATE payment SET {', '.join(k + '=?' for k in cols)} WHERE id=?", [p[k] for k in cols] + [p["id"]])
    if status:
        audit(c, actor, f"payment.{status}", {"payment_id": p["id"], "version": p["version"]})
    return p


def add_trace(c: sqlite3.Connection, pid: str, *lines: str) -> None:
    row = c.execute("SELECT trace FROM payment WHERE id=?", (pid,)).fetchone()
    c.execute("UPDATE payment SET trace=? WHERE id=?", (json.dumps(json.loads(row["trace"]) + list(lines)), pid))


# ================================================================== Simulated Bank calls (signed replies)
def bank(path: str, body: dict) -> dict | None:
    """Call the bank; return its reply only if the ECDSA signature and our nonce check out."""
    nonce = secrets.token_hex(16)
    try:
        r = httpx.post(f"{config.BANK_URL}{path}", json={**body, "nonce": nonce},
                       headers={"X-Internal-Token": INTERNAL}, timeout=10)
        r.raise_for_status()
        return bank_reply.verify(BANK_PUB, r.json(), nonce)
    except httpx.HTTPError:
        return None


def bank_get(path: str):
    try:
        return httpx.get(f"{config.BANK_URL}{path}", headers={"X-Internal-Token": INTERNAL}, timeout=5).json()
    except httpx.HTTPError:
        return None


# ================================================================== receipts + webhooks (Ed25519)
def sign_receipt(c: sqlite3.Connection, p: dict) -> None:
    receipt = {"receipt_id": "rcpt_" + uuid.uuid4().hex[:12], "payment_id": p["id"],
               "merchant": MERCHANT_BY_ID[p["merchant_id"]]["name"], "order_ref": p["order_ref"],
               "amount_cents": p["amount_cents"], "currency": p["currency"], "method": p["method"],
               "paid_with": f"{p['brand']} **** {p['last4']}" if p["method"] == "card" else "PayNow",
               "ledger_txn": p["capture_txn"], "paid_at": now_iso(), "key_id": SIGNING_KID}
    c.execute("UPDATE payment SET receipt=?, receipt_sig=? WHERE id=?",
              (json.dumps(receipt), ed25519_sign(SIGNING_KEY, canonical(receipt)), p["id"]))


def send_webhook(pid: str, event: str) -> None:
    """Signed event to the merchant: Ed25519 over 'timestamp.body'. Logged; retries are a later addition."""
    with closing(db()) as c:
        p = dict(c.execute("SELECT * FROM payment WHERE id=?", (pid,)).fetchone())
    payload = {"id": "evt_" + uuid.uuid4().hex[:12], "type": event, "created": now_iso(),
               "data": {"payment_id": p["id"], "order_ref": p["order_ref"], "status": p["status"],
                        "amount_cents": p["amount_cents"], "refunded_cents": p["refunded_cents"],
                        "currency": p["currency"]}}
    raw, ts = canonical(payload), str(int(time.time()))
    sig = ed25519_sign(SIGNING_KEY, ts.encode() + b"." + raw)
    try:
        r = httpx.post(MERCHANT_BY_ID[p["merchant_id"]]["webhook_url"], content=raw, timeout=5,
                       headers={"Content-Type": "application/json", "SPG-Timestamp": ts, "SPG-Signature": sig,
                                "SPG-Key-Id": SIGNING_KID})
        status = "delivered" if r.status_code < 300 else f"failed ({r.status_code})"
    except httpx.HTTPError:
        status = "failed (unreachable)"
    with closing(db()) as c, c:
        c.execute("INSERT INTO webhook VALUES (?,?,?,?,?,?,?)",
                  (payload["id"], pid, event, raw.decode(), sig, status, time.time()))


# ================================================================== payment engine: hold -> score -> capture
def capture(pid: str, actor: str = "system") -> dict:
    """Move the money: hold -> ledger transfer, then settle, sign the receipt and tell the merchant."""
    with closing(db()) as c:
        p = load(c, pid)
    merchant = MERCHANT_BY_ID[p["merchant_id"]]
    reply = bank("/capture", {"hold_id": p["hold_id"], "merchant_account": merchant["account"]})
    if not reply or reply["result"] != "captured" or reply["hold_id"] != p["hold_id"]:
        with closing(db()) as c, c:
            add_trace(c, pid, "Capture failed or bank reply not verified: funds stay on hold, nothing moved")
        raise HTTPException(502, "The bank did not confirm the capture; funds remain on hold")
    with closing(db()) as c, c:
        p = load(c, pid)
        p = save(c, p, "captured", actor, capture_txn=reply["ledger_txn"])
        p = save(c, p, "settled")   # SETTLEMENT_DELAY = 0 in the sandbox
        sign_receipt(c, p)
        add_trace(c, pid, f"Bank captured the hold: ledger transfer {reply['ledger_txn']} "
                          "(payer debited, merchant credited; entries sum to zero)",
                  "Bank reply signature verified (ECDSA P-256) and nonce matched",
                  "Settled (instant in the sandbox): the merchant received the funds now",
                  f"Receipt signed with Ed25519 (key {SIGNING_KID})")
    send_webhook(pid, "payment.settled")
    return p


def release(pid: str, status: str, reason: str, actor: str = "system") -> dict:
    with closing(db()) as c:
        p = load(c, pid)
    reply = bank("/release", {"hold_id": p["hold_id"]})
    if not reply or reply["result"] != "released":
        raise HTTPException(502, "The bank did not confirm releasing the hold")
    with closing(db()) as c, c:
        p = save(c, load(c, pid), status, actor, decline_reason=reason)
        add_trace(c, pid, f"Hold released: the payer's reserved funds were freed, nothing moved ({reason})")
    send_webhook(pid, f"payment.{status}")
    return p


def sweep_once() -> list[str]:
    """Free the funds of payments that stopped moving, so no payer's money stays reserved for ever.

      requires_action past its 5-minute code window ........ blocked (hold released)
      held past the analyst review window .................. expired (hold released)
      authorised for over 2 minutes (interrupted request) .. blocked (hold released)
      created and past its checkout expiry ................. expired

    If the bank will not confirm a release (for example the hold was already captured and the reply was lost),
    the payment is left as it is, an audit entry is written and the sweeper tries again in 5 minutes. That
    case needs the UNKNOWN state and reconciliation from the tech doc, which the prototype does not have yet.
    Returns the ids it changed."""
    now = time.time()
    done: list[str] = []
    with closing(db()) as c:
        stale = c.execute("SELECT id, status FROM payment WHERE status IN ('authorised','requires_action','held') "
                          "AND state_deadline IS NOT NULL AND state_deadline < ?", (now,)).fetchall()
        lapsed = c.execute("SELECT id FROM payment WHERE status='created' AND expires_at < ?", (now,)).fetchall()
    outcome = {"authorised": ("blocked", "interrupted"), "requires_action": ("blocked", "stepup_expired"),
               "held": ("expired", "review_timeout")}
    for r in stale:
        status, reason = outcome[r["status"]]
        try:
            release(r["id"], status, reason, "sweeper")
            done.append(r["id"])
        except HTTPException as e:
            with closing(db()) as c, c:
                c.execute("UPDATE payment SET state_deadline=? WHERE id=?", (now + 300, r["id"]))
                audit(c, "sweeper", "sweeper.release_failed", {"payment_id": r["id"], "detail": str(e.detail)})
    for r in lapsed:
        try:
            with closing(db()) as c, c:
                save(c, load(c, r["id"]), "expired", "sweeper", decline_reason="session_expired")
            done.append(r["id"])
        except HTTPException:
            pass
    return done


def after_hold(pid: str, reply: dict | None, extra_trace: list[str]) -> dict:
    """Shared by card and PayNow: check the bank's hold reply, score, then act on the band."""
    with closing(db()) as c, c:
        p = load(c, pid)
        if not reply or reply["payment_ref"] != pid or reply["amount_cents"] != p["amount_cents"]:
            add_trace(c, pid, *extra_trace, "No valid signed reply from the bank: payment refused, nothing held")
            save(c, p, "declined", decline_reason="bank_reply_invalid")
            out = {"status": "declined", "reason": "bank_reply_invalid"}
        elif reply["result"] != "authorised":
            add_trace(c, pid, *extra_trace, "Bank reply signature verified (ECDSA P-256) and nonce matched",
                      f"Bank declined at authorisation ({reply['reason']}): nothing reserved")
            save(c, p, "declined", payer_account=reply["account_id"], decline_reason=reply["reason"])
            out = {"status": "declined", "reason": reply["reason"]}
        else:
            # Every earlier attempt counts, declined ones too: a run of declines is what card testing looks like.
            recent = c.execute("SELECT COUNT(*) FROM payment WHERE payer_account=? AND id!=? AND created_at>? "
                               "AND status!='created'",
                               (reply["account_id"], pid, time.time() - fraud.VELOCITY_WINDOW)).fetchone()[0]
            first = not c.execute("SELECT 1 FROM payment WHERE payer_account=? AND status IN ('settled','refunded')",
                                  (reply["account_id"],)).fetchone()
            risk = fraud.score(p["amount_cents"], recent, first)
            if risk["band"] == "stepup" and p["method"] == "paynow_qr":
                risk["band"] = "allow"   # the payer already authenticated in their banking app
                risk["reasons"].append({"factor": "bank_app_authenticated", "points": 0})
            save(c, p, "authorised", payer_account=reply["account_id"], hold_id=reply["hold_id"],
                 risk_score=risk["score"], risk_band=risk["band"], risk_reasons=json.dumps(risk["reasons"]))
            add_trace(c, pid, *extra_trace, "Bank reply signature verified (ECDSA P-256) and nonce matched",
                      f"Funds reserved on the payer's account (hold {reply['hold_id']}); nothing moved yet",
                      f"Fraud score {risk['score']}/100 -> band '{risk['band']}' "
                      f"({', '.join(r['factor'] for r in risk['reasons'])})")
            out = {"status": "authorised", "risk": risk, "hold_id": reply["hold_id"]}
    if out["status"] == "declined":
        send_webhook(pid, "payment.declined")
        return out

    band = out["risk"]["band"]
    if band == "allow":
        p = capture(pid)
        out.update(status=p["status"], ledger_txn=p["capture_txn"])
    elif band == "stepup":
        otp = f"{secrets.randbelow(10**6):06d}"
        with closing(db()) as c, c:
            save(c, load(c, pid), "requires_action", otp_hash=hashlib.sha256(f"{pid}:{otp}".encode()).hexdigest(),
                 otp_tries=0)
            add_trace(c, pid, "Medium risk: second factor required before any money moves (code sent by email)")
        out.update(status="requires_action", dev_otp=otp)   # sandbox: the 'email' is shown on screen
    elif band == "hold":
        with closing(db()) as c, c:
            save(c, load(c, pid), "held")
            add_trace(c, pid, "Suspicious: payment HELD for a fraud analyst; funds stay reserved, not taken")
        send_webhook(pid, "payment.held")
        out["status"] = "held"
    else:
        release(pid, "blocked", "fraud_block")
        out["status"] = "blocked"
    return out


# ================================================================== merchant authentication
def check_merchant(request: Request, raw: bytes) -> dict:
    """X-Api-Key + X-Signature = HMAC-SHA256(secret, X-Timestamp + '.' + body), 5-minute window."""
    h = request.headers
    merchant = MERCHANTS.get(h.get("x-api-key", ""))
    if not merchant:
        raise HTTPException(401, "unknown API key")
    try:
        ts = datetime.fromisoformat(h.get("x-timestamp", "").replace("Z", "+00:00"))
        if ts.tzinfo is None:
            raise ValueError
    except ValueError:
        raise HTTPException(401, "X-Timestamp missing or not ISO-8601 with a timezone")
    if abs(time.time() - ts.timestamp()) > SIGNATURE_WINDOW:
        raise HTTPException(401, "request older than 5 minutes (replay protection)")
    if not hmac_ok(merchant["secret"], h["x-timestamp"].encode() + b"." + raw, h.get("x-signature", "")):
        raise HTTPException(401, "signature_invalid")
    return merchant


def merchant_headers(secret: bytes, raw: bytes, api_key: str = config.DEMO_API_KEY, idem: str | None = None,
                     ts: str | None = None) -> dict:
    """What a merchant's server sends (used by the demo shop and the tests)."""
    ts = ts or now_iso()
    h = {"X-Api-Key": api_key, "X-Timestamp": ts, "X-Signature": hmac_sha256(secret, ts.encode() + b"." + raw),
         "Content-Type": "application/json"}
    if idem:
        h["Idempotency-Key"] = idem
    return h


# ================================================================== /v1 merchant API
class PaymentIn(BaseModel):
    amount_cents: int
    currency: str = "SGD"
    order_reference: str
    methods: list[str] = ["card", "paynow_qr"]
    return_url: str | None = None


def session_out(p: dict) -> dict:
    return {"payment_id": p["id"], "status": p["status"], "checkout_url": f"{config.API_ORIGIN}/c/{p['id']}",
            "expires_at": iso(p["expires_at"])}


@app.post("/v1/payments", status_code=201)
async def create_payment(request: Request):
    raw = await request.body()
    merchant = check_merchant(request, raw)
    idem = request.headers.get("idempotency-key")
    if not idem:
        raise HTTPException(400, "Idempotency-Key header required")
    body = PaymentIn.model_validate_json(raw)
    if not (50 <= body.amount_cents <= 1_000_000) or body.currency != "SGD":
        raise HTTPException(400, "amount must be S$0.50 to S$10,000 in SGD")
    if not body.methods or not set(body.methods) <= {"card", "paynow_qr"}:
        raise HTTPException(400, "methods must be card and/or paynow_qr")

    def replay(old: sqlite3.Row) -> JSONResponse:
        """Same key again: the original payment, never a second one. A different request is a client bug."""
        if (old["amount_cents"], old["order_ref"]) != (body.amount_cents, body.order_reference):
            raise HTTPException(409, "idempotency_conflict: this Idempotency-Key was used with a different request")
        return JSONResponse(session_out(dict(old)) | {"replayed": True}, status_code=200)

    with closing(db()) as c:
        old = c.execute("SELECT * FROM payment WHERE merchant_id=? AND idempotency_key=?", (merchant["id"], idem)).fetchone()
    if old:
        return replay(old)
    now = time.time()
    p = {"id": "pi_" + secrets.token_hex(6), "merchant_id": merchant["id"], "order_ref": body.order_reference,
         "amount_cents": body.amount_cents, "currency": "SGD", "methods": json.dumps(body.methods), "method": None,
         "status": "created", "card_token": None, "last4": None, "brand": None, "card_fingerprint": None,
         "payer_account": None, "hold_id": None, "capture_txn": None, "refunded_cents": 0,
         "risk_score": None, "risk_band": None, "risk_reasons": None, "decline_reason": None,
         "otp_hash": None, "otp_tries": 0, "idempotency_key": idem, "return_url": body.return_url,
         "version": 1, "created_at": now, "expires_at": now + SESSION_MINUTES * 60,
         "trace": json.dumps(["Merchant request verified: API key + HMAC-SHA256 signature + timestamp window"]),
         "receipt": None, "receipt_sig": None}
    p["integrity_mac"] = payment_mac(p)
    try:
        with closing(db()) as c, c:
            c.execute(f"INSERT INTO payment ({','.join(p)}) VALUES ({','.join('?' * len(p))})", list(p.values()))
            audit(c, f"merchant:{merchant['id']}", "payment.created", {"payment_id": p["id"], "amount_cents": p["amount_cents"]})
    except sqlite3.IntegrityError:
        # two requests with the same key arrived together and the other one won: answer with its payment
        with closing(db()) as c:
            old = c.execute("SELECT * FROM payment WHERE merchant_id=? AND idempotency_key=?", (merchant["id"], idem)).fetchone()
        if not old:
            raise
        return replay(old)
    return session_out(p)


@app.get("/v1/payments/{pid}")
async def get_payment(pid: str, request: Request):
    """Server-confirmed status for the merchant (signed request with an empty body)."""
    merchant = check_merchant(request, b"")
    with closing(db()) as c:
        p = load(c, pid)
    if p["merchant_id"] != merchant["id"]:
        raise HTTPException(404, "payment not found")
    return public_view(p)


class RefundIn(BaseModel):
    payment_id: str
    amount_cents: int


@app.post("/v1/refunds")
async def create_refund(request: Request):
    raw = await request.body()
    merchant = check_merchant(request, raw)
    idem = request.headers.get("idempotency-key")
    if not idem:
        raise HTTPException(400, "Idempotency-Key header required")
    body = RefundIn.model_validate_json(raw)
    return await run_in_threadpool(do_refund, merchant, idem, body)


def replay_refund(old: sqlite3.Row, body: RefundIn) -> dict:
    """A repeat of an earlier refund request returns that refund; the same key on another request is refused."""
    if (old["payment_id"], old["amount_cents"]) != (body.payment_id, body.amount_cents):
        raise HTTPException(409, "idempotency_conflict: this Idempotency-Key was used with a different request")
    if old["ledger_txn"] is None:   # the first request is still talking to the bank
        raise HTTPException(409, "request_in_progress: the first request with this key is still running; retry shortly")
    return {"refund_id": old["id"], "status": "refunded", "ledger_txn": old["ledger_txn"], "replayed": True}


def do_refund(merchant: dict, idem: str, body: RefundIn) -> dict:
    def existing() -> sqlite3.Row | None:
        with closing(db()) as c:
            return c.execute("SELECT * FROM refund WHERE merchant_id=? AND idempotency_key=?", (merchant["id"], idem)).fetchone()

    if (old := existing()):
        return replay_refund(old, body)
    with closing(db()) as c:
        p = load(c, body.payment_id)
    if p["merchant_id"] != merchant["id"]:
        raise HTTPException(404, "payment not found")
    if p["status"] != "settled":
        raise HTTPException(409, f"Only settled payments can be refunded (this one is {p['status']})")
    if not 0 < body.amount_cents <= p["amount_cents"] - p["refunded_cents"]:
        raise HTTPException(400, "Refund must be more than 0 and no more than the amount not yet refunded")

    # Reserve the Idempotency-Key BEFORE any money moves. Of two simultaneous requests with the same key only
    # one can insert this row; the other is turned away here and never reaches the bank.
    rid = "rf_" + secrets.token_hex(6)
    try:
        with closing(db()) as c, c:
            c.execute("INSERT INTO refund VALUES (?,?,?,?,?,?,?)",
                      (rid, p["id"], merchant["id"], body.amount_cents, None, idem, time.time()))
    except sqlite3.IntegrityError:
        if (old := existing()):
            return replay_refund(old, body)
        raise

    reply = bank("/refund", {"capture_txn": p["capture_txn"], "amount_cents": body.amount_cents})
    if not reply or reply["result"] != "refunded":
        with closing(db()) as c, c:
            c.execute("DELETE FROM refund WHERE id=?", (rid,))   # nothing moved: the merchant may retry with this key
        raise HTTPException(502, f"Bank did not confirm the refund ({reply['reason'] if reply else 'no valid reply'})")
    with closing(db()) as c, c:
        c.execute("BEGIN IMMEDIATE")   # take the write lock first so two refunds cannot both read the old total
        c.execute("UPDATE refund SET ledger_txn=? WHERE id=?", (reply["ledger_txn"], rid))
        p = load(c, p["id"])
        refunded = p["refunded_cents"] + body.amount_cents
        p = save(c, p, "refunded" if refunded == p["amount_cents"] else None, f"merchant:{merchant['id']}",
                 refunded_cents=refunded)
        audit(c, f"merchant:{merchant['id']}", "refund.created",
              {"payment_id": p["id"], "refund_id": rid, "amount_cents": body.amount_cents})
        add_trace(c, p["id"], f"Refund {rid}: reverse transfer {reply['ledger_txn']} "
                              f"(merchant debited, payer credited S${body.amount_cents / 100:.2f})")
    send_webhook(p["id"], "payment.refunded")
    return {"refund_id": rid, "status": "refunded", "ledger_txn": reply["ledger_txn"],
            "payment_status": p["status"], "refunded_cents": p["refunded_cents"]}


class VerifyIn(BaseModel):
    receipt: dict
    signature: str


@app.post("/v1/receipts/verify")
def verify_receipt(v: VerifyIn):
    if v.receipt.get("key_id") != SIGNING_KID:
        return {"valid": False, "message": "Unknown signing key ID"}
    ok = ed25519_verify(SIGNING_PUB, canonical(v.receipt), v.signature)
    return {"valid": ok, "message": "Genuine SPG receipt (Ed25519 signature valid)" if ok
            else "NOT genuine: the receipt was changed or not signed by SPG"}


@app.get("/v1/keys/signing")
def signing_public_key():
    """SPG's public key: merchants and customers use it to check receipts and webhooks."""
    from cryptography.hazmat.primitives import serialization
    pem = SIGNING_PUB.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    return {"key_id": SIGNING_KID, "alg": "Ed25519", "public_key_pem": pem.decode()}


@app.post("/v1/payments/{pid}/capture")
def capture_internal(pid: str, x_internal_token: str = Header(default="")):
    """Internal: capture a cleared hold (normally automatic)."""
    if not secrets.compare_digest(x_internal_token, INTERNAL):
        raise HTTPException(401, "caller not trusted")
    with closing(db()) as c:
        p = load(c, pid)
    if p["status"] != "authorised" or p["risk_band"] != "allow":
        raise HTTPException(409, "Only an authorised, cleared payment can be captured")
    return public_view(capture(pid))


# ================================================================== hosted checkout (browser)
def make_session_token(p: dict) -> str:
    payload = b64(canonical({"pid": p["id"], "m": p["merchant_id"], "amt": p["amount_cents"],
                             "cur": p["currency"], "exp": int(p["expires_at"])}))
    return payload + "." + hmac_sha256(SESSION_KEY, payload.encode())


def check_session_token(token: str, p: dict) -> None:
    try:
        payload, sig = token.split(".")
    except ValueError:
        raise HTTPException(400, "Malformed session token")
    if not hmac_ok(SESSION_KEY, payload.encode(), sig):
        raise HTTPException(400, "Session token signature is invalid: the checkout data was changed. Payment refused.")
    data = json.loads(unb64(payload))
    if (data["pid"], data["m"], data["amt"], data["cur"]) != (p["id"], p["merchant_id"], p["amount_cents"], p["currency"]):
        raise HTTPException(400, "Session token does not match this payment. Payment refused.")
    if data["exp"] < time.time():
        raise HTTPException(400, "Checkout session expired")


def expire_if_due(c: sqlite3.Connection, p: dict) -> dict:
    if p["status"] == "created" and p["expires_at"] < time.time():
        p = save(c, p, "expired", decline_reason="session_expired")
        c.commit()
    return p


def open_for_payment(pid: str, session_token: str) -> dict:
    with closing(db()) as c:
        p = expire_if_due(c, load(c, pid))
    check_session_token(session_token, p)
    if p["status"] != "created":
        raise HTTPException(409, f"Payment is already {p['status']}")
    return p


@app.get("/api/checkout/{pid}")
def checkout_data(pid: str):
    with closing(db()) as c:
        p = expire_if_due(c, load(c, pid))
    return {"id": p["id"], "merchant": MERCHANT_BY_ID[p["merchant_id"]]["name"], "order_ref": p["order_ref"],
            "amount_cents": p["amount_cents"], "currency": p["currency"], "status": p["status"],
            "methods": json.loads(p["methods"]), "session_token": make_session_token(p),
            "vault_origin": config.VAULT_ORIGIN}


class CardIn(BaseModel):
    # The last 4 digits and brand are NOT taken from the browser: the vault reports them for the token.
    session_token: str
    card_token: str


@app.post("/v1/payments/{pid}/card")
def pay_by_card(pid: str, body: CardIn):
    p = open_for_payment(pid, body.session_token)
    if "card" not in json.loads(p["methods"]):
        raise HTTPException(400, "Card is not enabled for this payment")
    with closing(db()) as c, c:
        save(c, load(c, pid), None, method="card", card_token=body.card_token)
    nonce = secrets.token_hex(16)     # the vault passes it to the bank; we check the bank echoes it
    try:
        r = httpx.post(f"{config.VAULT_ORIGIN}/authorise", headers={"X-Internal-Token": INTERNAL}, timeout=20,
                       json={"token": body.card_token, "payment_ref": pid, "amount_cents": p["amount_cents"],
                             "currency": p["currency"], "nonce": nonce})
    except httpx.HTTPError:
        r = None
    if r is None or r.status_code >= 400:
        reason = r.json().get("detail", "vault error") if r is not None else "vault unreachable"
        raise HTTPException(400, f"Card could not be used: {reason}")
    res = r.json()
    with closing(db()) as c, c:
        save(c, load(c, pid), None, card_fingerprint=res["fingerprint"], last4=res["last4"], brand=res["brand"])
    reply = bank_reply.verify(BANK_PUB, res["bank"], nonce)
    out = after_hold(pid, reply, ["Card entered in the vault iframe: spg-api never saw the card number",
                                  "Session token signature verified: amount taken from the server, not the browser",
                                  "Payment record checksum (HMAC-SHA256) verified before every change",
                                  *res["trace"]])
    return JSONResponse({"payment_id": pid, **out}, status_code=402 if out["status"] == "declined" else 200)


class StepUpIn(BaseModel):
    session_token: str
    otp: str


@app.post("/v1/payments/{pid}/stepup")
def step_up(pid: str, body: StepUpIn):
    with closing(db()) as c:
        p = load(c, pid)
    check_session_token(body.session_token, p)
    if p["status"] != "requires_action":
        raise HTTPException(409, f"Payment is {p['status']}, not waiting for a code")
    if (p["state_deadline"] or 0) < time.time():   # the code is valid for 5 minutes (tech doc 6.9.2)
        release(pid, "blocked", "stepup_expired", "payer")
        raise HTTPException(400, "The code expired, so the payment was cancelled and your funds released.")
    ok = secrets.compare_digest(hashlib.sha256(f"{pid}:{body.otp.strip()}".encode()).hexdigest(), p["otp_hash"] or "")
    if ok:
        with closing(db()) as c, c:
            save(c, load(c, pid), None, otp_hash=None)
            add_trace(c, pid, "Second factor verified for this payment and amount")
        p = capture(pid, "payer")
        return {"payment_id": pid, "status": p["status"], "ledger_txn": p["capture_txn"]}
    with closing(db()) as c, c:
        p = save(c, load(c, pid), None, otp_tries=p["otp_tries"] + 1)
        add_trace(c, pid, f"Wrong verification code (attempt {p['otp_tries']} of {OTP_TRIES})")
    if p["otp_tries"] >= OTP_TRIES:
        release(pid, "blocked", "stepup_failed", "payer")
        return {"payment_id": pid, "status": "blocked"}
    raise HTTPException(400, f"Wrong code. {OTP_TRIES - p['otp_tries']} attempt(s) left.")


class QrIn(BaseModel):
    session_token: str


@app.post("/v1/paynow/{pid}/qr")
def paynow_qr(pid: str, body: QrIn):
    p = open_for_payment(pid, body.session_token)
    if "paynow_qr" not in json.loads(p["methods"]):
        raise HTTPException(400, "PayNow is not enabled for this payment")
    expiry = min(p["expires_at"], time.time() + QR_MINUTES * 60)
    payload = emvqr.build(uen=config.DEMO_MERCHANT_UEN, amount_cents=p["amount_cents"],
                          merchant_name=MERCHANT_BY_ID[p["merchant_id"]]["name"], reference=pid,
                          expiry_yyyymmdd=time.strftime("%Y%m%d", time.gmtime(expiry)))
    return {"qr_payload": payload, "qr_image": segno.make(payload, error="m").svg_data_uri(scale=5),
            "expires_at": iso(expiry), "bank_app_url": config.BANK_APP_URL}


class PayNowCallback(BaseModel):
    payment_ref: str
    payer_account: str
    amount_cents: int


@app.post("/v1/paynow/callback")
async def paynow_callback(request: Request, x_bank_signature: str = Header(default="")):
    raw = await request.body()
    if not hmac_ok(PAYNOW_SECRET, raw, x_bank_signature):
        with closing(db()) as c, c:
            audit(c, "bank", "paynow.callback_rejected", {"reason": "bad_signature"})
        raise HTTPException(401, "Bank signature invalid: callback rejected, no money moved")
    cb = PayNowCallback.model_validate_json(raw)
    return await run_in_threadpool(handle_paynow, cb)


def handle_paynow(cb: PayNowCallback) -> dict:
    with closing(db()) as c:
        p = expire_if_due(c, load(c, cb.payment_ref))
    if p["status"] != "created":
        raise HTTPException(409, f"Payment is already {p['status']}")
    if "paynow_qr" not in json.loads(p["methods"]):
        raise HTTPException(400, "PayNow is not enabled for this payment")
    if cb.amount_cents != p["amount_cents"]:
        raise HTTPException(400, "Amount does not match the payment: callback rejected")
    with closing(db()) as c, c:
        save(c, load(c, p["id"]), None, method="paynow_qr")
    reply = bank("/authorise", {"payment_ref": p["id"], "amount_cents": p["amount_cents"],
                                "currency": p["currency"], "account_id": cb.payer_account})
    out = after_hold(p["id"], reply, ["PayNow QR (SGQR/EMVCo) scanned in the banking app; QR CRC-16 checked",
                                      "Bank callback signature (HMAC-SHA256) verified; reference and amount match"])
    return {"payment_ref": p["id"], **{k: v for k, v in out.items() if k != "dev_otp"}}


def public_view(p: dict) -> dict:
    return {"payment_id": p["id"], "merchant": MERCHANT_BY_ID[p["merchant_id"]]["name"], "order_ref": p["order_ref"],
            "amount_cents": p["amount_cents"], "refunded_cents": p["refunded_cents"], "currency": p["currency"],
            "status": p["status"], "method": p["method"],
            "card": f"{p['brand']} **** {p['last4']}" if p["last4"] else None,
            "risk": {"score": p["risk_score"], "band": p["risk_band"],
                     "reasons": json.loads(p["risk_reasons"]) if p["risk_reasons"] else []},
            "decline_reason": p["decline_reason"], "ledger_txn": p["capture_txn"],
            "receipt": json.loads(p["receipt"]) if p["receipt"] else None, "receipt_signature": p["receipt_sig"]}


@app.get("/api/payments/{pid}")
def payment_for_browser(pid: str):
    """Result page view (payment ids are unguessable; no card number or secret is ever included)."""
    with closing(db()) as c:
        row = c.execute("SELECT * FROM payment WHERE id=?", (pid,)).fetchone()
    if not row:
        raise HTTPException(404, "payment not found")
    p = dict(row)
    return {**public_view(p), "integrity_ok": mac_ok(p), "trace": json.loads(p["trace"])}


# ================================================================== fraud analyst
@app.get("/api/reviews")
def review_queue(_staff: dict = Depends(require_analyst)):
    with closing(db()) as c:
        rows = c.execute("SELECT * FROM payment WHERE status='held' ORDER BY amount_cents DESC").fetchall()
    return [public_view(dict(r)) | {"payer_account": r["payer_account"]} for r in rows]


class DecisionIn(BaseModel):
    decision: str
    reason: str


@app.post("/v1/reviews/{pid}/decision")
def review_decision(pid: str, d: DecisionIn, staff_user: dict = Depends(require_analyst)):
    """Analyst approve = capture, reject = release. The server checks the ANALYST role and an MFA-backed
    session on every call, and the decision is attributed to the signed-in analyst (tech doc 6.9.4)."""
    if d.decision not in ("approve", "reject") or len(d.reason.strip()) < 3:
        raise HTTPException(400, "decision must be approve or reject, with a reason")
    actor = f"analyst:{staff_user['username']}"
    with closing(db()) as c, c:
        p = load(c, pid)
        if p["status"] != "held":
            raise HTTPException(409, f"Payment is {p['status']}, not held for review")
        audit(c, actor, f"review.{d.decision}", {"payment_id": pid, "reason": d.reason.strip()})
        add_trace(c, pid, f"Fraud analyst {staff_user['username']} decided: {d.decision.upper()} ({d.reason.strip()})")
    p = (capture(pid, actor) if d.decision == "approve" else release(pid, "blocked", "analyst_rejected", actor))
    return public_view(p)


# ================================================================== demo merchant (plays the shop's own server)
class BuyIn(BaseModel):
    amount_cents: int


MERCHANT_INBOX: list[dict] = []


@app.post("/demo/buy")
async def demo_buy(b: BuyIn):
    raw = json.dumps({"amount_cents": b.amount_cents, "currency": "SGD",
                      "order_reference": "ORD-" + secrets.token_hex(3).upper(),
                      "methods": ["card", "paynow_qr"], "return_url": f"{config.API_ORIGIN}/"}).encode()
    m = MERCHANTS[config.DEMO_API_KEY]
    async with httpx.AsyncClient() as client:
        r = await client.post(f"{config.API_ORIGIN}/v1/payments", content=raw,
                              headers=merchant_headers(m["secret"], raw, idem=str(uuid.uuid4())))
    if r.status_code != 201:
        raise HTTPException(r.status_code, r.text)
    return r.json()


class DemoRefundIn(BaseModel):
    payment_id: str
    amount_cents: int


@app.post("/demo/refund")
async def demo_refund(b: DemoRefundIn):
    raw = json.dumps({"payment_id": b.payment_id, "amount_cents": b.amount_cents}).encode()
    m = MERCHANTS[config.DEMO_API_KEY]
    async with httpx.AsyncClient() as client:
        r = await client.post(f"{config.API_ORIGIN}/v1/refunds", content=raw, timeout=20,
                              headers=merchant_headers(m["secret"], raw, idem="rf-" + uuid.uuid4().hex[:10]))
    return JSONResponse(r.json(), status_code=r.status_code)


@app.post("/demo/webhook")
async def demo_webhook(request: Request):
    """The shop's webhook endpoint: verifies SPG's Ed25519 signature before trusting the event."""
    raw = await request.body()
    ts = request.headers.get("spg-timestamp", "0")
    ok = (request.headers.get("spg-key-id") == SIGNING_KID and ts.isdigit()
          and abs(time.time() - int(ts)) < SIGNATURE_WINDOW
          and ed25519_verify(SIGNING_PUB, ts.encode() + b"." + raw, request.headers.get("spg-signature", "")))
    event = json.loads(raw)
    MERCHANT_INBOX.insert(0, {"type": event["type"], "payment_id": event["data"]["payment_id"],
                              "status": event["data"]["status"], "verified": ok, "at": event["created"]})
    del MERCHANT_INBOX[20:]
    if not ok:
        raise HTTPException(400, "signature invalid")
    return {"received": True}


@app.get("/demo/orders")
def demo_orders():
    with closing(db()) as c:
        rows = c.execute("SELECT * FROM payment WHERE merchant_id=? ORDER BY created_at DESC LIMIT 15",
                         (config.DEMO_MERCHANT_ID,)).fetchall()
    accts = bank_get("/accounts") or []
    merchant = next((a for a in accts if a["id"] == config.DEMO_MERCHANT_ACCOUNT), None)
    return {"orders": [public_view(dict(r)) for r in rows], "webhooks": MERCHANT_INBOX,
            "merchant_balance_cents": merchant["balance_cents"] if merchant else None}


# ================================================================== security panel data + tamper demos
@app.get("/api/config")
def ui_config():
    return {"vault_origin": config.VAULT_ORIGIN, "bank_app_url": config.BANK_APP_URL}


@app.get("/api/security", **DEMO)
def security_overview():
    with closing(db()) as c:
        rows = c.execute("SELECT * FROM payment ORDER BY created_at DESC LIMIT 10").fetchall()
        payments = [{"id": r["id"], "amount_cents": r["amount_cents"], "status": r["status"], "method": r["method"],
                     "version": r["version"], "integrity_mac": r["integrity_mac"], "integrity_ok": mac_ok(r)}
                    for r in rows]
        chain = verify_chain(c)
        events = [dict(r) for r in c.execute("SELECT * FROM audit_event ORDER BY seq DESC LIMIT 15").fetchall()]
        hooks = [dict(r) for r in c.execute("SELECT id, payment_id, event, status, signature FROM webhook "
                                            "ORDER BY at DESC LIMIT 8").fetchall()]
    try:
        vault_rows = httpx.get(f"{config.VAULT_ORIGIN}/debug/rows", headers={"X-Internal-Token": INTERNAL}, timeout=5).json()
    except httpx.HTTPError:
        vault_rows = []
    return {"payments": payments, "audit": chain, "events": events, "vault": vault_rows, "webhooks": hooks,
            "accounts": bank_get("/accounts") or [], "ledger": bank_get("/ledger") or {"txns": [], "check": {}}}


@app.post("/api/demo/tamper/payment/{pid}", **DEMO)
def tamper_payment(pid: str):
    """Simulates an attacker editing the database directly (bypassing the app)."""
    with closing(db()) as c, c:
        c.execute("UPDATE payment SET amount_cents = amount_cents * 10 WHERE id=?", (pid,))
    return {"ok": True, "message": "Amount multiplied by 10 directly in the database"}


@app.post("/api/demo/tamper/audit", **DEMO)
def tamper_audit():
    with closing(db()) as c, c:
        row = c.execute("SELECT seq, data FROM audit_event ORDER BY seq LIMIT 1").fetchone()
        if not row:
            raise HTTPException(404, "audit log is empty")
        data = json.loads(row["data"])
        data["amount_cents"] = 1
        c.execute("UPDATE audit_event SET data=? WHERE seq=?", (json.dumps(data, sort_keys=True), row["seq"]))
    return {"ok": True, "message": f"Audit entry {row['seq']} edited directly in the database"}


@app.post("/api/demo/tamper/ledger", **DEMO)
def tamper_ledger():
    try:
        httpx.post(f"{config.BANK_URL}/debug/tamper", headers={"X-Internal-Token": INTERNAL}, timeout=5)
    except httpx.HTTPError:
        raise HTTPException(502, "bank unreachable")
    return {"ok": True, "message": "S$500 added to Alice's balance directly in the bank database"}


@app.post("/api/demo/reset", **DEMO)
def reset_demo():
    with closing(db()) as c, c:
        for t in ("payment", "refund", "webhook", "audit_event"):
            c.execute(f"DELETE FROM {t}")
        c.execute("DELETE FROM sqlite_sequence WHERE name='audit_event'")
    MERCHANT_INBOX.clear()
    for url in (f"{config.VAULT_ORIGIN}/debug/reset", f"{config.BANK_URL}/debug/reset"):
        try:
            httpx.post(url, headers={"X-Internal-Token": INTERNAL}, timeout=5)
        except httpx.HTTPError:
            pass
    return {"ok": True}


# ================================================================== pages
def page(name: str) -> FileResponse:
    return FileResponse(config.WEB / name)


@app.get("/")
def store():
    return page("store.html")


@app.get("/c/{pid}")
def checkout_page(pid: str):
    return page("checkout.html")


@app.get("/result/{pid}")
def result_page(pid: str):
    return page("result.html")


@app.get("/verify")
def verify_page():
    return page("verify.html")


@app.get("/analyst")
def analyst_page(request: Request):
    try:
        require_analyst(request)
    except HTTPException:   # not signed in (or not an analyst): go to the sign-in page first
        return RedirectResponse("/login?next=/analyst", status_code=303)
    return page("analyst.html")


@app.get("/login")
def login_page():
    return page("login.html")


@app.get("/dev/authenticator", **DEMO)
def authenticator_page():
    return page("authenticator.html")


@app.get("/api/dev/authenticator", **DEMO)
def authenticator_data():
    """Demo mode only: shows the analyst's current TOTP code, standing in for the phone's authenticator app."""
    d = staff.dev_authenticator()
    d["qr_image"] = segno.make(d["otpauth_uri"], error="m").svg_data_uri(scale=4)
    return d


@app.get("/security", **DEMO)
def security_page():
    return page("security.html")


@app.get("/health")
def health():
    return {"ok": True}


@app.post("/internal/sweep", include_in_schema=False)
def sweep_now(x_internal_token: str = Header(default="")):
    """Run the expiry sweep now instead of waiting for the timer (operators and tests). Internal callers only."""
    if not secrets.compare_digest(x_internal_token, INTERNAL):
        raise HTTPException(401, "caller not trusted")
    return {"changed": sweep_once()}


@app.get("/favicon.ico", include_in_schema=False)
def favicon():
    return RedirectResponse("/static/favicon.svg")
