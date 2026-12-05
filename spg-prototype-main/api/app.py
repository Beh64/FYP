"""spg-api: checkout, payments, fraud, review queue, receipts, audit log (tech doc 6.4, 6.9, 6.13, 7).

Routes are named as in the sequence diagrams:

  Figure 10, 20   POST /v1/payment_sessions            merchant creates a session (SPG-Key, SPG-Timestamp, SPG-Signature,
                                                       Idempotency-Key)
                  GET  /checkout/{session}             the hosted checkout page (amount bound in a signed token)
                  POST /checkout/{session}/confirm     confirm(session token, card token) -> score -> authorise
  Figure 11       POST /checkout/{session}/verify      the emailed 6-digit code
  Figure 21       POST /checkout/{session}/paynow      choose PayNow: score, build the SGQR payload
                  POST /callbacks/paynow               signed callback from the Simulated Bank
  Figure 12       POST /auth/login, /auth/mfa          (api/staff.py)
  Figure 13       GET  /backoffice/reviews?status=HELD
                  POST /backoffice/reviews/{id}/decision
  Figure 14       the webhook and reconciliation work is done by spg-worker (worker/app.py); this service only
                  enqueues jobs and applies the reconciled result at POST /internal/payments/{id}/reconcile

The card number never reaches this service: it talks to spg-vault, which talks to the Simulated Acquirer.
What each step reports is the text printed on the matching arrow in the TD (common/flows.py).
"""
from __future__ import annotations

import hashlib
import json
import logging
import re
import secrets
import sqlite3
import threading
import time
import uuid
from contextlib import asynccontextmanager, closing
from datetime import datetime, timezone

import httpx
import segno
from fastapi import Depends, FastAPI, Header, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from starlette.concurrency import run_in_threadpool
from starlette.exceptions import HTTPException as StarletteHTTPException

from api import fraud, staff
from common import config, emvqr, flows, merchants, schema
from common.crypto import (b64, canonical, ecdsa_verify, ed25519_sign, ed25519_verify, hmac_ok, hmac_sha256,
                           sha256_hex, unb64)
from common.errors import fail
from common.headers import add_security_headers

log = logging.getLogger("spg-api")

config.ensure_keys()
schema.init()
SESSION_KEY = config.secret("session_key")
INTEGRITY_KEY = config.secret("integrity_key")
INTERNAL = config.secret("internal_token").hex()
SIGNING_KEY = config.private_key("receipt_ed25519")      # Ed25519: receipts
SIGNING_PUB = config.public_key("receipt_ed25519")
SIGNING_KID = config.key_ids()["receipt"]
ACQUIRER_PUB = config.public_key("acquirer_ecdsa_p256")
MERCHANTS = merchants.registry()
MERCHANT_BY_ID = merchants.by_id()
SIGNATURE_WINDOW = 300
OTP_TRIES = 3
QR_MINUTES = 10
EMAIL = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,120}\.[^@\s]{2,20}$")

# How long a payment may sit in a state before the sweeper acts on it (tech doc 6.7 and Figure 5).
STATE_SECONDS = {"PROCESSING": config.ACQUIRER_TIMEOUT * 3, "REQUIRES_ACTION": config.STEPUP_MINUTES * 60,
                 "HELD": config.HELD_REVIEW_HOURS * 3600, "UNKNOWN": config.UNKNOWN_AFTER_SECONDS}

db = schema.connect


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
        fail(404, "not_found", "Not found")


DEMO = {"dependencies": [Depends(demo_only)], "include_in_schema": config.DEMO_MODE}

# ------------------------------------------------------------------ one error format (tech doc 6.13)
_CODES = {400: "invalid_request", 401: "unauthorized", 403: "forbidden", 404: "not_found", 409: "conflict",
          422: "invalid_request", 429: "rate_limited", 502: "upstream_error"}


def _error(status: int, code: str, message: str) -> JSONResponse:
    return JSONResponse({"error": {"code": code, "message": message, "request_id": "req_" + secrets.token_hex(6)}},
                        status_code=status)


@app.exception_handler(StarletteHTTPException)
async def http_error(_req: Request, exc: StarletteHTTPException):
    d = exc.detail
    if isinstance(d, dict) and "code" in d:
        return _error(exc.status_code, d["code"], d["message"])
    return _error(exc.status_code, _CODES.get(exc.status_code, "error"), str(d))


@app.exception_handler(RequestValidationError)
async def validation_error(_req: Request, exc: RequestValidationError):
    first = exc.errors()[0] if exc.errors() else {}
    where = ".".join(str(x) for x in first.get("loc", []) if x != "body")
    return _error(422, "invalid_request", f"{where}: {first.get('msg', 'invalid request')}".strip(": "))


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# ================================================================== audit log (SHA-256 hash chain)
GENESIS = "0" * 64


def audit_hash(prev_hash: str, at: float, actor: str, action: str, data: dict) -> str:
    return sha256_hex(prev_hash.encode() + canonical({"at": at, "actor": actor, "action": action, "data": data}))


def audit(c: sqlite3.Connection, actor: str, action: str, data: dict) -> None:
    """append event, hash = SHA-256(prev_hash + event)  (Figure 20 step 20)."""
    if not c.in_transaction:
        c.execute("BEGIN IMMEDIATE")   # take the write lock BEFORE reading the last hash, or two writers fork the chain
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


# Back-office sign-in (Figure 12). Its events go into the same audit chain.
staff_router, require_analyst, current_staff = staff.setup(db, audit)
app.include_router(staff_router)


# ================================================================== step list: the text of the TD's arrows
def tr(c: sqlite3.Connection, pid: str, fig: int, step: int, **values) -> None:
    """Record that arrow `step` of Figure `fig` happened for this payment, worded as in the TD. Once per step."""
    if c.execute("SELECT 1 FROM trace WHERE payment_id=? AND fig=? AND step=?", (pid, fig, step)).fetchone():
        return
    c.execute("INSERT INTO trace (payment_id, at, fig, step, line) VALUES (?,?,?,?,?)",
              (pid, time.time(), fig, step, flows.text(fig, step, **values)))


def note(c: sqlite3.Connection, pid: str, text: str) -> None:
    """A step the TD does not draw (a decline, a failure path): plain text, no figure number."""
    c.execute("INSERT INTO trace (payment_id, at, fig, step, line) VALUES (?,?,?,?,?)", (pid, time.time(), None, None, text))


def trace_for(c: sqlite3.Connection, pid: str) -> list[dict]:
    rows = c.execute("SELECT fig, step, line FROM trace WHERE payment_id=? ORDER BY id", (pid,)).fetchall()
    drawn = sorted((r for r in rows if r["fig"] is not None), key=lambda r: (r["fig"], r["step"]))
    other = [r for r in rows if r["fig"] is None]
    return [{"fig": r["fig"], "step": r["step"], "text": r["line"]} for r in drawn + other]


# ================================================================== payment checksum + state machine (Figure 5)
MAC_FIELDS = ("id", "merchant_id", "amount_cents", "currency", "state", "card_token", "version")   # tech doc 7.7


def payment_mac(p) -> str:
    return hmac_sha256(INTEGRITY_KEY, canonical({k: p[k] for k in MAC_FIELDS}))


def mac_ok(p) -> bool:
    return hmac_ok(INTEGRITY_KEY, canonical({k: p[k] for k in MAC_FIELDS}), p["integrity_mac"])


def load(c: sqlite3.Connection, pid: str) -> dict:
    row = c.execute("SELECT * FROM payment WHERE id=?", (pid,)).fetchone()
    if not row:
        fail(404, "payment_not_found", "payment not found")
    p = dict(row)
    if not mac_ok(p):
        audit(c, "system", "integrity.alert", {"payment_id": pid})
        c.commit()
        fail(409, "integrity_check_failed", "Payment record failed its integrity check (possible tampering). Action refused.")
    return p


# Figure 5. REQUIRES_ACTION and HELD both end in BLOCKED when refused; a payment nobody finishes is EXPIRED.
ALLOWED = {
    "CREATED": {"PROCESSING", "REQUIRES_ACTION", "HELD", "BLOCKED", "EXPIRED"},
    "REQUIRES_ACTION": {"PROCESSING", "BLOCKED"},
    "HELD": {"PROCESSING", "BLOCKED", "EXPIRED"},
    "PROCESSING": {"SUCCEEDED", "FAILED", "UNKNOWN"},
    "UNKNOWN": {"SUCCEEDED", "FAILED"},
    "SUCCEEDED": {"REFUNDED"},
}
EVENT_FOR_STATE = {"SUCCEEDED": "payment.succeeded", "FAILED": "payment.failed", "HELD": "payment.held",
                   "BLOCKED": "payment.blocked", "EXPIRED": "payment.expired", "REFUNDED": "payment.refunded"}


def save(c: sqlite3.Connection, p: dict, state: str | None = None, actor: str = "system", **fields) -> dict:
    """Write changes with a new version and checksum. A state change must be one Figure 5 draws; it is recorded as a
    PAYMENT_EVENT and as a hash-chained audit event."""
    old = p["state"]
    changed = bool(state) and state != old
    if changed:
        if state not in ALLOWED.get(old, set()):
            fail(409, "illegal_state_change", f"Illegal state change {old} -> {state}")
        fields["state"] = state
        # when the sweeper may step in if nothing else has moved this payment on (None = never)
        fields["state_deadline"] = time.time() + STATE_SECONDS[state] if state in STATE_SECONDS else None
    p.update(fields, version=p["version"] + 1)
    p["integrity_mac"] = payment_mac(p)
    cols = [*fields, "version", "integrity_mac"]
    c.execute(f"UPDATE payment SET {', '.join(k + '=?' for k in cols)} WHERE id=?", [p[k] for k in cols] + [p["id"]])
    if changed:
        c.execute("INSERT INTO payment_event (payment_id, from_state, to_state, at) VALUES (?,?,?,?)",
                  (p["id"], old, state, time.time()))
        audit(c, actor, f"payment.{state.lower()}", {"payment_id": p["id"], "from": old, "version": p["version"]})
    return p


def card_label(p: dict) -> str | None:
    return f"{p['brand']} **** {p['card_last4']}" if p.get("card_last4") else None


# ================================================================== queue, email, webhook jobs (spg-worker takes them)
def enqueue_webhook(c: sqlite3.Connection, p: dict, event_type: str) -> None:
    payload = {"id": "evt_" + uuid.uuid4().hex[:12], "type": event_type, "created": now_iso(),
               "data": {"payment_id": p["id"], "order_ref": p["order_ref"], "state": p["state"],
                        "amount_cents": p["amount_cents"], "refunded_cents": p["refunded_cents"],
                        "currency": p["currency"]}}
    c.execute("INSERT INTO webhook_delivery VALUES (?,?,?,?,?,?,?,?,?)",
              (payload["id"], p["id"], event_type, json.dumps(payload, sort_keys=True), 0, None, time.time(),
               "pending", time.time()))


def queue_email(c: sqlite3.Connection, to: str | None, subject: str, body: str, sent: bool = False) -> None:
    if not to:
        return
    c.execute("INSERT INTO email_outbox (to_addr, subject, body, queued_at, sent_at) VALUES (?,?,?,?,?)",
              (to, subject, body, time.time(), time.time() if sent else None))


def notify(c: sqlite3.Connection, p: dict) -> None:
    """Webhook for the new state (if the merchant should hear about it)."""
    if p["state"] in EVENT_FOR_STATE:
        enqueue_webhook(c, p, EVENT_FOR_STATE[p["state"]])


# ================================================================== receipts (Ed25519)
def sign_receipt(c: sqlite3.Connection, p: dict) -> dict:
    body = {"receipt_id": "rcpt_" + uuid.uuid4().hex[:12], "payment_id": p["id"],
            "merchant": MERCHANT_BY_ID[p["merchant_id"]]["name"], "order_ref": p["order_ref"],
            "amount_cents": p["amount_cents"], "currency": p["currency"], "method": p["method"],
            "paid_with": card_label(p) if p["method"] == "card" else "PayNow",
            "authorisation": p["auth_code"], "paid_at": now_iso(), "key_id": SIGNING_KID}
    c.execute("INSERT INTO receipt VALUES (?,?,?,?,?)",
              (body["receipt_id"], p["id"], json.dumps(body), ed25519_sign(SIGNING_KEY, canonical(body)), SIGNING_KID))
    return body


# ================================================================== outcomes of a payment
AUTH_STEPS = {   # event reported by the vault -> {figure: step} of the arrow it corresponds to
    "authorise": {20: 11, 10: 13, 13: 9}, "unwrap": {20: 12}, "decrypt": {20: 13},
    "request": {20: 14, 10: 14, 13: 10}, "reply": {20: 15, 10: 15, 13: 11}, "verified": {20: 16},
    "approved": {20: 17, 10: 16, 13: 12},
}


def trace_authorisation(c: sqlite3.Connection, pid: str, path: str, events: list[str], approved: bool) -> None:
    figs = (20, 13) if path == "review" else (20, 10)
    for ev in events + (["approved"] if approved else []):
        if ev in ("reply", "verified") and not approved:
            continue   # a decline is described in plain text instead (the TD draws the approved case)
        for fig, step in AUTH_STEPS.get(ev, {}).items():
            if fig in figs:
                tr(c, pid, fig, step)


def succeed(c: sqlite3.Connection, pid: str, auth_code: str | None, actor: str, path: str) -> dict:
    """PROCESSING / UNKNOWN -> SUCCEEDED: integrity MAC, Ed25519 receipt, audit event, webhook + email jobs."""
    p = save(c, load(c, pid), "SUCCEEDED", actor, auth_code=auth_code)
    receipt = sign_receipt(c, p)
    notify(c, p)
    queue_email(c, p["guest_email"], f"Your receipt from {receipt['merchant']}",
                f"Thank you. You paid S${p['amount_cents'] / 100:.2f} to {receipt['merchant']} "
                f"(order {p['order_ref']}) with {receipt['paid_with']}. Receipt {receipt['receipt_id']}.")
    tr(c, pid, 14, 1)
    if path in ("allow", "stepup"):
        for fig, step in ((10, 17), (10, 18), (10, 19), (20, 18), (20, 19), (20, 20), (20, 21)):
            tr(c, pid, fig, step)
    elif path == "review":
        for fig, step in ((13, 13), (13, 14), (13, 15), (20, 18), (20, 19), (20, 20), (20, 21)):
            tr(c, pid, fig, step)
    elif path == "paynow":
        tr(c, pid, 21, 12)
        tr(c, pid, 21, 14)
    elif path == "reconcile":
        tr(c, pid, 14, 10)
    return p


def decline(c: sqlite3.Connection, pid: str, reason: str, actor: str = "system") -> dict:
    p = save(c, load(c, pid), "FAILED", actor, decline_reason=reason)
    note(c, pid, f"The acquirer declined the payment ({reason}). State FAILED: nothing was charged.")
    notify(c, p)
    return p


def go_unknown(c: sqlite3.Connection, pid: str, why: str) -> dict:
    p = save(c, load(c, pid), "UNKNOWN", "system", decline_reason=why)
    note(c, pid, "No reply from the acquirer in time, so the payment is UNKNOWN. SPG will ask the acquirer for the "
                 "final result and will never submit it again.")
    return p


def open_case(c: sqlite3.Connection, pid: str, opened_for: str) -> None:
    c.execute("INSERT INTO review_case VALUES (?,?,?,?,?,?,?,?)",
              ("rv_" + secrets.token_hex(5), pid, None, None, None, opened_for, time.time(), None))


def block(c: sqlite3.Connection, pid: str, reason: str, actor: str = "system", case: str | None = None) -> dict:
    p = save(c, load(c, pid), "BLOCKED", actor, decline_reason=reason)
    if case:
        open_case(c, pid, case)
    notify(c, p)
    return p


def authorise(pid: str, path: str) -> dict:
    """PROCESSING -> SUCCEEDED / FAILED / UNKNOWN. Asks spg-vault to authorise with the acquirer exactly once.
    Whatever happens, the payment is never submitted a second time."""
    with closing(db()) as c:
        p = load(c, pid)
    if p["state"] != "PROCESSING":
        fail(409, "not_processing", f"Payment is {p['state']}, not ready to authorise")
    res, why = None, "timeout"
    try:
        r = httpx.post(f"{config.VAULT_ORIGIN}/authorise", headers={"X-Internal-Token": INTERNAL},
                       timeout=config.ACQUIRER_TIMEOUT + 5,
                       json={"token": p["card_token"], "payment_ref": pid, "amount_cents": p["amount_cents"],
                             "currency": p["currency"], "nonce": secrets.token_hex(16)})
        if r.status_code == 200:
            res = r.json()
        elif r.status_code in (404, 409):
            res, why = {"result": "declined", "reason": "card_token_invalid", "events": ["authorise"]}, ""
    except (httpx.HTTPError, ValueError):
        pass
    with closing(db()) as c, c:
        if res is None or res["result"] == "no_reply":
            trace_authorisation(c, pid, path, (res or {}).get("events", ["authorise"]), False)
            return go_unknown(c, pid, (res or {}).get("reason") or why)
        approved = res["result"] == "approved"
        trace_authorisation(c, pid, path, res["events"], approved)
        if approved:
            return succeed(c, pid, res["auth_code"], "system", path)
        return decline(c, pid, res["reason"] or "declined")


# ================================================================== merchant authentication (tech doc 6.13)
def check_merchant(request: Request, raw: bytes) -> dict:
    """SPG-Key + SPG-Signature = hex(HMAC_SHA256(secret, SPG-Timestamp + '.' + body)); the timestamp must be within
    5 minutes (replay protection)."""
    h = request.headers
    merchant = MERCHANTS.get(h.get("spg-key", ""))
    if not merchant:
        fail(401, "api_key_invalid", "The API key is not recognised.")
    ts = h.get("spg-timestamp", "")
    if not ts.isdigit() or abs(time.time() - int(ts)) > SIGNATURE_WINDOW or \
            not hmac_ok(merchant["secret"], ts.encode() + b"." + raw, h.get("spg-signature", "")):
        fail(401, "signature_invalid", "The request signature does not match.")
    return merchant


def merchant_headers(secret: bytes, raw: bytes, api_key: str = config.DEMO_API_KEY, idem: str | None = None,
                     ts: str | None = None) -> dict:
    """What a merchant's server sends (used by the demo shop and the tests)."""
    ts = ts or str(int(time.time()))
    h = {"SPG-Key": api_key, "SPG-Timestamp": ts, "SPG-Signature": hmac_sha256(secret, ts.encode() + b"." + raw),
         "Content-Type": "application/json"}
    if idem:
        h["Idempotency-Key"] = idem
    return h


# ================================================================== views
def risk_of(c: sqlite3.Connection, pid: str) -> dict | None:
    r = c.execute("SELECT * FROM risk_assessment WHERE payment_id=? ORDER BY id DESC LIMIT 1", (pid,)).fetchone()
    return {"score": r["score"], "band": r["band"], "reasons": json.loads(r["reasons"]),
            "model_version": r["model_version"]} if r else None


def public_view(c: sqlite3.Connection, p: dict) -> dict:
    rc = c.execute("SELECT * FROM receipt WHERE payment_id=?", (p["id"],)).fetchone()
    return {"id": p["id"], "session_id": p["id"], "merchant": MERCHANT_BY_ID[p["merchant_id"]]["name"],
            "order_ref": p["order_ref"], "amount_cents": p["amount_cents"], "refunded_cents": p["refunded_cents"],
            "currency": p["currency"], "state": p["state"], "method": p["method"], "card": card_label(p),
            "risk": risk_of(c, p["id"]), "decline_reason": p["decline_reason"], "auth_code": p["auth_code"],
            "receipt": json.loads(rc["body"]) if rc else None, "receipt_signature": rc["signature"] if rc else None}


def session_out(p: dict) -> dict:
    return {"id": p["id"], "session_id": p["id"], "state": p["state"], "checkout_url": f"{config.API_ORIGIN}/checkout/{p['id']}",
            "expires_at": iso(p["expires_at"])}


# ================================================================== /v1 merchant API: Figure 10 steps 1-3
class PaymentSessionIn(BaseModel):
    amount_cents: int
    currency: str = "SGD"
    order_reference: str
    payment_methods: list[str] = ["card", "paynow"]
    return_url: str | None = None


@app.post("/v1/payment_sessions", status_code=201)
async def create_payment_session(request: Request):
    raw = await request.body()
    merchant = check_merchant(request, raw)                                    # step 2
    idem = request.headers.get("idempotency-key")
    if not idem:
        fail(400, "idempotency_key_required", "Idempotency-Key header required")
    try:
        body = PaymentSessionIn.model_validate_json(raw)
    except ValueError as e:
        fail(422, "invalid_request", str(e).splitlines()[0])
    if not (50 <= body.amount_cents <= 1_000_000) or body.currency != "SGD":
        fail(400, "invalid_request", "amount must be S$0.50 to S$10,000 in SGD")
    if not body.payment_methods or not set(body.payment_methods) <= {"card", "paynow"}:
        fail(400, "invalid_request", "payment_methods must be card and/or paynow")

    def replay(old: sqlite3.Row) -> JSONResponse:
        """Same key again: the original session, never a second one. A different request is a client bug."""
        if (old["amount_cents"], old["order_ref"]) != (body.amount_cents, body.order_reference):
            fail(409, "idempotency_conflict", "This Idempotency-Key was used with a different request.")
        return JSONResponse(session_out(dict(old)) | {"replayed": True}, status_code=200)

    with closing(db()) as c:
        old = c.execute("SELECT * FROM payment WHERE merchant_id=? AND idempotency_key=?", (merchant["id"], idem)).fetchone()
    if old:
        return replay(old)
    now = time.time()
    p = {"id": "ps_" + secrets.token_hex(6), "merchant_id": merchant["id"], "order_ref": body.order_reference,
         "amount_cents": body.amount_cents, "currency": "SGD", "payment_methods": json.dumps(body.payment_methods),
         "method": None, "state": "CREATED", "card_token": None, "card_last4": None, "brand": None,
         "card_fingerprint": None, "guest_email": None, "auth_code": None, "refunded_cents": 0,
         "decline_reason": None, "otp_hash": None, "otp_tries": 0, "idempotency_key": idem,
         "return_url": body.return_url, "version": 1, "created_at": now,
         "expires_at": now + config.SESSION_MINUTES * 60, "state_deadline": None, "qr_expires_at": None}
    p["integrity_mac"] = payment_mac(p)
    try:
        with closing(db()) as c, c:
            c.execute(f"INSERT INTO payment ({','.join(p)}) VALUES ({','.join('?' * len(p))})", list(p.values()))
            c.execute("INSERT INTO payment_event (payment_id, from_state, to_state, at) VALUES (?,?,?,?)",
                      (p["id"], None, "CREATED", now))
            audit(c, f"merchant:{merchant['id']}", "payment.created", {"payment_id": p["id"], "amount_cents": p["amount_cents"]})
            for step in (1, 2, 3):
                tr(c, p["id"], 10, step)
    except sqlite3.IntegrityError:
        # two requests with the same key arrived together and the other one won: answer with its session
        with closing(db()) as c:
            old = c.execute("SELECT * FROM payment WHERE merchant_id=? AND idempotency_key=?", (merchant["id"], idem)).fetchone()
        if not old:
            raise
        return replay(old)
    return session_out(p)


@app.get("/v1/payments/{pid}")
async def get_payment(pid: str, request: Request):
    """Server-confirmed state for the merchant (a signed request with an empty body)."""
    merchant = check_merchant(request, b"")
    with closing(db()) as c:
        p = load(c, pid)
        if p["merchant_id"] != merchant["id"]:
            fail(404, "payment_not_found", "payment not found")
        return public_view(c, p)


@app.get("/v1/payments")
async def list_payments(request: Request):
    merchant = check_merchant(request, b"")
    with closing(db()) as c:
        rows = c.execute("SELECT * FROM payment WHERE merchant_id=? ORDER BY created_at DESC LIMIT 50",
                         (merchant["id"],)).fetchall()
        return {"data": [public_view(c, dict(r)) for r in rows]}


class RefundIn(BaseModel):
    payment_id: str
    amount_cents: int


@app.post("/v1/refunds")
async def create_refund(request: Request):
    raw = await request.body()
    merchant = check_merchant(request, raw)
    idem = request.headers.get("idempotency-key")
    if not idem:
        fail(400, "idempotency_key_required", "Idempotency-Key header required")
    try:
        body = RefundIn.model_validate_json(raw)
    except ValueError as e:
        fail(422, "invalid_request", str(e).splitlines()[0])
    return await run_in_threadpool(do_refund, merchant, idem, body)


def replay_refund(old: sqlite3.Row, body: RefundIn) -> dict:
    """A repeat of an earlier refund request returns that refund; the same key on another request is refused."""
    if (old["payment_id"], old["amount_cents"]) != (body.payment_id, body.amount_cents):
        fail(409, "idempotency_conflict", "This Idempotency-Key was used with a different request.")
    if old["status"] != "SUCCEEDED":   # the first request is still talking to the acquirer
        fail(409, "request_in_progress", "The first request with this key is still running; retry shortly.")
    return {"refund_id": old["id"], "status": "SUCCEEDED", "replayed": True}


def do_refund(merchant: dict, idem: str, body: RefundIn) -> dict:
    """Refund through spg-vault to the acquirer, checking the integrity MAC first (tech doc 7.11.8)."""
    def existing() -> sqlite3.Row | None:
        with closing(db()) as c:
            return c.execute("SELECT * FROM refund WHERE merchant_id=? AND idempotency_key=?", (merchant["id"], idem)).fetchone()

    if (old := existing()):
        return replay_refund(old, body)
    with closing(db()) as c:
        p = load(c, body.payment_id)
    if p["merchant_id"] != merchant["id"]:
        fail(404, "payment_not_found", "payment not found")
    if p["state"] != "SUCCEEDED":
        fail(409, "not_refundable", f"Only SUCCEEDED payments can be refunded (this one is {p['state']})")
    if not 0 < body.amount_cents <= p["amount_cents"] - p["refunded_cents"]:
        fail(400, "invalid_request", "Refund must be more than 0 and no more than the amount not yet refunded")

    # Reserve the Idempotency-Key BEFORE any money moves. Of two simultaneous requests with the same key only
    # one can insert this row; the other is turned away here and never reaches the acquirer.
    rid = "rf_" + secrets.token_hex(6)
    try:
        with closing(db()) as c, c:
            c.execute("INSERT INTO refund VALUES (?,?,?,?,?,?,?,?)",
                      (rid, p["id"], merchant["id"], body.amount_cents, "PENDING", None, idem, time.time()))
    except sqlite3.IntegrityError:
        if (old := existing()):
            return replay_refund(old, body)
        raise

    try:
        r = httpx.post(f"{config.VAULT_ORIGIN}/refund", headers={"X-Internal-Token": INTERNAL}, timeout=20,
                       json={"payment_ref": p["id"], "amount_cents": body.amount_cents})
        res = r.json() if r.status_code == 200 else {"result": "no_reply", "reason": "vault_error"}
    except (httpx.HTTPError, ValueError):
        res = {"result": "no_reply", "reason": "vault_unreachable"}
    if res["result"] != "refunded":
        with closing(db()) as c, c:
            c.execute("DELETE FROM refund WHERE id=?", (rid,))   # nothing moved: the merchant may retry with this key
        fail(502, "refund_failed", f"The acquirer did not confirm the refund ({res.get('reason')})")
    with closing(db()) as c, c:
        c.execute("BEGIN IMMEDIATE")   # take the write lock first so two refunds cannot both read the old total
        c.execute("UPDATE refund SET status='SUCCEEDED', acquirer_ref=? WHERE id=?", (res.get("refund_ref"), rid))
        p = load(c, p["id"])
        refunded = p["refunded_cents"] + body.amount_cents
        p = save(c, p, "REFUNDED" if refunded == p["amount_cents"] else None, f"merchant:{merchant['id']}",
                 refunded_cents=refunded)
        audit(c, f"merchant:{merchant['id']}", "refund.created",
              {"payment_id": p["id"], "refund_id": rid, "amount_cents": body.amount_cents})
        note(c, p["id"], f"Refund {rid} of S${body.amount_cents / 100:.2f} confirmed by the acquirer "
                         "(signature and nonce verified by spg-vault).")
        if p["state"] == "REFUNDED":
            notify(c, p)
        else:   # a part refund keeps the payment SUCCEEDED, but the merchant still hears about it
            enqueue_webhook(c, p, "payment.refunded")
    return {"refund_id": rid, "status": "SUCCEEDED", "payment_state": p["state"], "refunded_cents": p["refunded_cents"]}


# ================================================================== receipts
class VerifyIn(BaseModel):
    receipt: dict
    signature: str


@app.post("/v1/receipts/verify")
def verify_receipt(v: VerifyIn):
    """Check a pasted receipt and signature (the public verifier, Figure 33)."""
    if v.receipt.get("key_id") != SIGNING_KID:
        return {"valid": False, "message": "Unknown signing key ID"}
    ok = ed25519_verify(SIGNING_PUB, canonical(v.receipt), v.signature)
    return {"valid": ok, "message": "Genuine SPG receipt (Ed25519 signature valid)" if ok
            else "NOT genuine: the receipt was changed or not signed by SPG"}


@app.get("/v1/receipts/{rid}/verify")
def verify_receipt_by_id(rid: str):
    """Public receipt verification by receipt id (tech doc 6.13)."""
    with closing(db()) as c:
        row = c.execute("SELECT * FROM receipt WHERE id=?", (rid,)).fetchone()
    if not row:
        fail(404, "receipt_not_found", "receipt not found")
    ok = ed25519_verify(SIGNING_PUB, canonical(json.loads(row["body"])), row["signature"])
    return {"receipt_id": rid, "valid": ok, "key_id": row["key_id"]}


@app.get("/v1/keys/signing")
def signing_public_key():
    """SPG's public key: merchants and customers use it to check receipts."""
    from cryptography.hazmat.primitives import serialization
    pem = SIGNING_PUB.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    return {"key_id": SIGNING_KID, "alg": "Ed25519", "public_key_pem": pem.decode()}


# ================================================================== hosted checkout (browser): Figure 10 steps 5-18
def make_session_token(p: dict) -> str:
    payload = b64(canonical({"pid": p["id"], "m": p["merchant_id"], "amt": p["amount_cents"],
                             "cur": p["currency"], "exp": int(p["expires_at"])}))
    return payload + "." + hmac_sha256(SESSION_KEY, payload.encode())


def check_session_token(token: str, p: dict) -> None:
    try:
        payload, sig = token.split(".")
    except ValueError:
        fail(400, "session_token_invalid", "Malformed session token")
    if not hmac_ok(SESSION_KEY, payload.encode(), sig):
        fail(400, "session_token_invalid", "Session token signature is invalid: the checkout data was changed. Payment refused.")
    data = json.loads(unb64(payload))
    if (data["pid"], data["m"], data["amt"], data["cur"]) != (p["id"], p["merchant_id"], p["amount_cents"], p["currency"]):
        fail(400, "session_token_invalid", "Session token does not match this payment. Payment refused.")
    if data["exp"] < time.time():
        fail(400, "session_expired", "Checkout session expired")


def expire_if_due(c: sqlite3.Connection, p: dict) -> dict:
    if p["state"] == "CREATED" and p["expires_at"] < time.time():
        p = save(c, p, "EXPIRED", decline_reason="session_expired")
        notify(c, p)
        c.commit()
    return p


def open_for_payment(pid: str, session_token: str) -> dict:
    with closing(db()) as c:
        p = expire_if_due(c, load(c, pid))
    check_session_token(session_token, p)
    if p["state"] != "CREATED":
        fail(409, "already_processed", f"Payment is already {p['state']}")
    return p


@app.get("/checkout/{pid}")
def checkout_page(pid: str):
    """Figure 10 steps 5-6: the checkout page, with the amount bound in a signed token."""
    with closing(db()) as c, c:
        p = expire_if_due(c, load(c, pid))
        tr(c, pid, 10, 5)
        tr(c, pid, 10, 6)
    data = {"id": p["id"], "merchant": MERCHANT_BY_ID[p["merchant_id"]]["name"], "order_ref": p["order_ref"],
            "amount_cents": p["amount_cents"], "currency": p["currency"], "state": p["state"],
            "payment_methods": json.loads(p["payment_methods"]), "session_token": make_session_token(p),
            "vault_origin": config.VAULT_ORIGIN, "demo": config.DEMO_MODE}
    html = (config.WEB / "checkout.html").read_text(encoding="utf-8")
    return HTMLResponse(html.replace("{{SPG_SESSION}}", json.dumps(data).replace("<", "\\u003c")))


def vault_info(card_token: str) -> dict:
    try:
        r = httpx.get(f"{config.VAULT_ORIGIN}/tokens/{card_token}/info", headers={"X-Internal-Token": INTERNAL}, timeout=10)
    except httpx.HTTPError:
        fail(502, "vault_unreachable", "The card vault could not be reached. Nothing was charged.")
    if r.status_code != 200:
        fail(400, "card_token_invalid", "That card token is not valid. Please enter the card again.")
    return r.json()


class ConfirmIn(BaseModel):
    # The last 4 digits and brand are NOT taken from the browser: the vault reports them for the token.
    session_token: str
    card_token: str
    email: str


def card_history(c: sqlite3.Connection, pid: str, fingerprint: str) -> tuple[int, bool]:
    """(earlier attempts with this card inside the velocity window, whether the card is new)."""
    uses = c.execute("SELECT COUNT(*) FROM payment WHERE card_fingerprint=? AND id!=? AND created_at>? "
                     "AND state!='CREATED'", (fingerprint, pid, time.time() - fraud.VELOCITY_WINDOW)).fetchone()[0]
    paid = c.execute("SELECT 1 FROM payment WHERE card_fingerprint=? AND state IN ('SUCCEEDED','REFUNDED')",
                     (fingerprint,)).fetchone()
    return uses, not paid


def assess(c: sqlite3.Connection, pid: str, card: bool = True, **features) -> dict:
    """Fraud Engine: score(features) -> RiskAssessment, stored. For a card payment these are Figure 10 steps 11-12;
    a PayNow payment is scored at Figure 21 step 4, which the caller records."""
    risk = fraud.score(**features)
    c.execute("INSERT INTO risk_assessment (payment_id, score, band, reasons, model_version) VALUES (?,?,?,?,?)",
              (pid, risk["score"], risk["band"], json.dumps(risk["reasons"]), risk["model_version"]))
    if card:
        tr(c, pid, 10, 11)
        tr(c, pid, 10, 12, score=risk["score"], band=fraud.BAND_NAMES[risk["band"]])
    return risk


@app.post("/checkout/{pid}/confirm")
def confirm(pid: str, body: ConfirmIn):
    """Figure 10 steps 10-13 and Figure 11 steps 1-5: confirm(session token, card token) -> score -> act on the band."""
    p = open_for_payment(pid, body.session_token)
    if "card" not in json.loads(p["payment_methods"]):
        fail(400, "method_not_enabled", "Card is not enabled for this payment")
    email = body.email.strip()
    if not EMAIL.match(email):
        fail(400, "invalid_email", "Please enter a valid email address: the receipt and any code are sent there.")
    info = vault_info(body.card_token)                    # last4, brand and fingerprint come from the vault
    with closing(db()) as c, c:
        p = save(c, load(c, pid), None, method="card", card_token=body.card_token, card_last4=info["last4"],
                 brand=info["brand"], card_fingerprint=info["fingerprint"], guest_email=email)
        for fig, step in info["flow"]:                    # what the vault did when it tokenised the card
            tr(c, pid, fig, step)
        tr(c, pid, 10, 10)
        tr(c, pid, 20, 8)
        tr(c, pid, 20, 9)
        uses, new_card = card_history(c, pid, info["fingerprint"])
        risk = assess(c, pid, amount_cents=p["amount_cents"], card_uses_before=uses, new_card=new_card)
        band = risk["band"]
        if band == "ALLOW":
            tr(c, pid, 20, 10)
            p = save(c, p, "PROCESSING")
        elif band == "STEP_UP":
            for step in (1, 2):
                tr(c, pid, 11, step)
            tr(c, pid, 11, 3, score=risk["score"])
            p = save(c, p, "REQUIRES_ACTION")
            tr(c, pid, 11, 4)
            tr(c, pid, 11, 5)
            code = f"{secrets.randbelow(10 ** 6):06d}"
            p = save(c, p, None, otp_hash=hashlib.sha256(f"{pid}:{code}".encode()).hexdigest(), otp_tries=0)
            queue_email(c, email, "Your SPG verification code",
                        f"Your verification code is {code}. It works for {config.STEPUP_MINUTES} minutes. "
                        "If you did not try to pay, ignore this email.", sent=True)
            tr(c, pid, 11, 8)
        elif band == "HOLD":
            p = save(c, p, "HELD")
            open_case(c, pid, "HELD")
            note(c, pid, "Suspicious (score 60-84): payment HELD for a fraud analyst. Nothing is charged until they decide.")
            notify(c, p)
        else:
            p = block(c, pid, "fraud_block")
            note(c, pid, "Score 85-100: payment BLOCKED. Nothing was charged.")
    if band == "ALLOW":
        authorise(pid, "allow")
    with closing(db()) as c:
        return public_view(c, load(c, pid))


class CodeIn(BaseModel):
    session_token: str
    code: str


@app.post("/checkout/{pid}/verify")
def verify_code(pid: str, body: CodeIn):
    """Figure 11 steps 9-17: the 6-digit code from the email (hashed, 5 minute expiry, 3 tries)."""
    with closing(db()) as c:
        p = load(c, pid)
    check_session_token(body.session_token, p)
    if p["state"] != "REQUIRES_ACTION":
        fail(409, "not_waiting_for_code", f"Payment is {p['state']}, not waiting for a code")
    if (p["state_deadline"] or 0) < time.time():
        with closing(db()) as c, c:
            block(c, pid, "stepup_expired", case="stepup_failed")
            for step in (15, 16, 17):
                tr(c, pid, 11, step)
        fail(400, "code_expired", "The code expired, so the payment was cancelled. Nothing was charged.")
    ok = secrets.compare_digest(hashlib.sha256(f"{pid}:{body.code.strip()}".encode()).hexdigest(), p["otp_hash"] or "")
    with closing(db()) as c, c:
        for step in (9, 10, 11):
            tr(c, pid, 11, step)
        p = save(c, load(c, pid), None, otp_tries=p["otp_tries"] + 1)
        if ok:
            p = save(c, p, "PROCESSING", otp_hash=None)
            tr(c, pid, 11, 12)
            tr(c, pid, 11, 13)
        elif p["otp_tries"] >= OTP_TRIES:
            block(c, pid, "stepup_failed", case="stepup_failed")
            for step in (15, 16, 17):
                tr(c, pid, 11, step)
    if ok:
        authorise(pid, "stepup")
        with closing(db()) as c, c:
            tr(c, pid, 11, 14)
    with closing(db()) as c:
        view = public_view(c, load(c, pid))
    if not ok and view["state"] == "REQUIRES_ACTION":
        fail(400, "wrong_code", f"Wrong code. {OTP_TRIES - p['otp_tries']} attempt(s) left.")
    return view


# ================================================================== PayNow QR: Figure 21
def paynow_ref(pid: str) -> str:
    """The reference in the QR: the payment id plus an HMAC, so SPG can tell its own reference at the callback."""
    return pid + "." + hmac_sha256(SESSION_KEY, ("paynow:" + pid).encode())[:12]


class PayNowIn(BaseModel):
    session_token: str
    email: str | None = None


@app.post("/checkout/{pid}/paynow")
def choose_paynow(pid: str, body: PayNowIn):
    """Figure 21 steps 3-7: open checkout, choose PayNow -> fraud score must be Allow -> SGQR payload with CRC16."""
    p = open_for_payment(pid, body.session_token)
    if "paynow" not in json.loads(p["payment_methods"]):
        fail(400, "method_not_enabled", "PayNow is not enabled for this payment")
    email = (body.email or "").strip() or None
    if email and not EMAIL.match(email):
        fail(400, "invalid_email", "Please enter a valid email address.")
    with closing(db()) as c, c:
        for step in (1, 2, 3):
            tr(c, pid, 21, step)
        p = save(c, load(c, pid), None, method="paynow", guest_email=email or p["guest_email"])
        risk = assess(c, pid, card=False, amount_cents=p["amount_cents"])
        if risk["band"] != "ALLOW":     # tech doc 7.11.6: PayNow needs a fraud band of Allow
            note(c, pid, f"Fraud score {risk['score']} is not Allow, so PayNow is not offered for this payment.")
            fail(409, "paynow_not_available", "PayNow is not available for this payment. Please pay by card.")
        tr(c, pid, 21, 4)
        expiry = min(p["expires_at"], time.time() + QR_MINUTES * 60)
        payload = emvqr.build(uen=config.DEMO_MERCHANT_UEN, amount_cents=p["amount_cents"],
                              merchant_name=MERCHANT_BY_ID[p["merchant_id"]]["name"], reference=paynow_ref(pid),
                              expiry_yyyymmdd=time.strftime("%Y%m%d", time.gmtime(expiry)))
        save(c, p, None, qr_expires_at=expiry)
        for step in (5, 6, 7):
            tr(c, pid, 21, step)
    return {"qr_payload": payload, "qr_image": segno.make(payload, error="m").svg_data_uri(scale=5),
            "expires_at": iso(expiry), "bank_app_url": config.BANK_APP_URL}


class PayNowCallback(BaseModel):
    ref: str
    amount_cents: int
    bank_txn_id: str


@app.post("/callbacks/paynow")
async def paynow_callback(request: Request, bank_signature: str = Header(default="", alias="Bank-Signature")):
    """Figure 21 step 10: the Simulated Bank's signed callback {ref, amount, bank txn id}."""
    raw = await request.body()
    if not ecdsa_verify(ACQUIRER_PUB, raw, bank_signature):
        with closing(db()) as c, c:
            audit(c, "bank", "paynow.callback_rejected", {"reason": "bad_signature"})
        fail(401, "callback_invalid", "Bank signature invalid: callback rejected, no payment made")
    try:
        cb = PayNowCallback.model_validate_json(raw)
    except ValueError:
        fail(400, "invalid_request", "Malformed callback")
    return await run_in_threadpool(handle_paynow, cb)


def handle_paynow(cb: PayNowCallback) -> dict:
    """Figure 21 steps 11-13: verify ref, amount and not already paid, then PROCESSING -> SUCCEEDED."""
    pid, _, mac = cb.ref.partition(".")
    if not secrets.compare_digest(mac, hmac_sha256(SESSION_KEY, ("paynow:" + pid).encode())[:12]):
        with closing(db()) as c, c:
            audit(c, "bank", "paynow.callback_rejected", {"reason": "bad_reference"})
        fail(400, "callback_invalid", "The reference is not one SPG issued: callback rejected")
    with closing(db()) as c, c:
        p = expire_if_due(c, load(c, pid))
        if p["state"] != "CREATED":      # a callback for an already-paid reference is ignored (replay protection)
            audit(c, "bank", "paynow.callback_rejected", {"reason": "not_created", "payment_id": pid, "state": p["state"]})
            c.commit()   # keep the audit entry: raising below would otherwise roll it back
            fail(409, "already_paid", f"Payment is already {p['state']}")
        if p["method"] != "paynow" or p["qr_expires_at"] is None:
            fail(400, "callback_invalid", "PayNow was not chosen for this payment")
        if cb.amount_cents != p["amount_cents"]:
            audit(c, "bank", "paynow.callback_rejected", {"reason": "amount_mismatch", "payment_id": pid})
            c.commit()
            fail(400, "amount_mismatch", "Amount does not match the payment: callback rejected")
        if time.time() > p["qr_expires_at"] + 5:
            fail(400, "qr_expired", "The QR code expired")
        for step in (8, 9, 10, 11):
            tr(c, pid, 21, step)
        save(c, p, "PROCESSING", "bank")
        p = succeed(c, pid, cb.bank_txn_id, "bank", "paynow")
        return public_view(c, p)


# ================================================================== status and outcome (Figure 10 step 18, Figure 21 step 13)
@app.get("/checkout/{pid}/status")
def checkout_status(pid: str):
    """What the checkout and outcome pages poll. Payment ids are unguessable; no card number or secret is included."""
    with closing(db()) as c, c:
        row = c.execute("SELECT * FROM payment WHERE id=?", (pid,)).fetchone()
        if not row:
            fail(404, "payment_not_found", "payment not found")
        p = dict(row)
        if p["state"] == "SUCCEEDED" and p["method"] == "paynow":
            tr(c, pid, 21, 13)
        return {**public_view(c, p), "integrity_ok": mac_ok(p), "trace": trace_for(c, pid),
                "figures": {str(k): v for k, v in flows.TITLES.items()}}


@app.get("/checkout/{pid}/outcome")
def outcome_page(pid: str):
    return FileResponse(config.WEB / "outcome.html")


# ================================================================== back office: Figure 13
@app.get("/backoffice/reviews")
def review_queue(status: str = "HELD", _staff: dict = Depends(require_analyst)):
    """Figure 13 steps 2-3: held payments, masked card only."""
    if status not in ("HELD", "BLOCKED"):
        fail(400, "invalid_request", "status must be HELD or BLOCKED")
    with closing(db()) as c:
        rows = c.execute("SELECT r.id AS review_id, r.opened_for, p.* FROM review_case r JOIN payment p "
                         "ON p.id=r.payment_id WHERE r.decision IS NULL AND p.state=? "
                         "ORDER BY p.amount_cents DESC", (status,)).fetchall()
        out = []
        for r in rows:
            p = dict(r)
            history = c.execute("SELECT COUNT(*) FROM payment WHERE card_fingerprint=? AND id!=?",
                                (p["card_fingerprint"], p["id"])).fetchone()[0] if p["card_fingerprint"] else 0
            out.append({"id": p["review_id"], "payment_id": p["id"], "order_ref": p["order_ref"],
                        "amount_cents": p["amount_cents"], "card": card_label(p), "state": p["state"],
                        "opened_for": p["opened_for"], "risk": risk_of(c, p["id"]), "history": history})
        return out


class DecisionIn(BaseModel):
    decision: str
    reason: str


@app.post("/backoffice/reviews/{rid}/decision")
def review_decision(rid: str, d: DecisionIn, staff_user: dict = Depends(require_analyst)):
    """Figure 13 steps 5-15. The server checks the ANALYST role and an MFA-backed session on every call, writes the
    decision to the audit log first, and only then lets an approved payment go to the acquirer."""
    decision = d.decision.upper()
    if decision not in ("APPROVE", "REJECT") or len(d.reason.strip()) < 3:
        fail(400, "invalid_request", "decision must be APPROVE or REJECT, with a reason")
    actor = f"analyst:{staff_user['email']}"
    with closing(db()) as c, c:
        case = c.execute("SELECT * FROM review_case WHERE id=?", (rid,)).fetchone()
        if not case:
            fail(404, "review_not_found", "review case not found")
        pid = case["payment_id"]
        p = load(c, pid)
        if case["decision"] is not None or p["state"] != "HELD":
            fail(409, "not_held", f"Payment is {p['state']}, not held for review")
        for step in (1, 2, 3, 4):
            tr(c, pid, 13, step)
        if decision == "APPROVE":
            tr(c, pid, 13, 5)
        tr(c, pid, 13, 6)
        tr(c, pid, 13, 7)
        audit(c, actor, f"review.{decision.lower()}", {"payment_id": pid, "review_id": rid, "reason": d.reason.strip()})
        tr(c, pid, 13, 8)                                    # append decision (actor, reason, prev_hash)
        c.execute("UPDATE review_case SET analyst_id=?, decision=?, reason=?, decided_at=? WHERE id=?",
                  (staff_user["email"], decision, d.reason.strip(), time.time(), rid))
        if decision == "REJECT":
            note(c, pid, f"Fraud analyst {staff_user['email']} decided: REJECT ({d.reason.strip()}). State BLOCKED.")
            block(c, pid, "analyst_rejected", actor)
        else:
            note(c, pid, f"Fraud analyst {staff_user['email']} decided: APPROVE ({d.reason.strip()}).")
            save(c, p, "PROCESSING", actor)
    if decision == "APPROVE":
        authorise(pid, "review")
    with closing(db()) as c:
        return public_view(c, load(c, pid))


# ================================================================== spg-worker and the sweeper
def sweep_once() -> list[str]:
    """Move payments that stopped moving, so nothing stays half-done for ever.

      PROCESSING past 3x the acquirer timeout (interrupted request) .. UNKNOWN (spg-worker reconciles; never re-submitted)
      REQUIRES_ACTION past its 5-minute code window ................... BLOCKED
      HELD past the analyst review window ............................ EXPIRED
      CREATED and past its checkout expiry ........................... EXPIRED

    Returns the ids it changed."""
    now = time.time()
    done: list[str] = []
    with closing(db()) as c:
        stale = c.execute("SELECT id, state FROM payment WHERE state IN ('PROCESSING','REQUIRES_ACTION','HELD') "
                          "AND state_deadline IS NOT NULL AND state_deadline < ?", (now,)).fetchall()
        lapsed = c.execute("SELECT id FROM payment WHERE state='CREATED' AND expires_at < ?", (now,)).fetchall()
    for r in stale:
        try:
            with closing(db()) as c, c:
                if r["state"] == "PROCESSING":
                    go_unknown(c, r["id"], "interrupted")
                elif r["state"] == "REQUIRES_ACTION":
                    block(c, r["id"], "stepup_expired", "sweeper", "stepup_failed")
                    for step in (15, 16, 17):
                        tr(c, r["id"], 11, step)
                else:
                    p = save(c, load(c, r["id"]), "EXPIRED", "sweeper", decline_reason="review_timeout")
                    notify(c, p)
            done.append(r["id"])
        except Exception:   # HTTPException from a guarded transition, or a tampered row: skip it, keep sweeping
            log.exception("sweeper skipped %s", r["id"])
    for r in lapsed:
        try:
            with closing(db()) as c, c:
                p = save(c, load(c, r["id"]), "EXPIRED", "sweeper", decline_reason="session_expired")
                notify(c, p)
            done.append(r["id"])
        except Exception:
            log.exception("sweeper skipped %s", r["id"])
    return done


class ReconcileIn(BaseModel):
    result: str            # approved | declined | not_found, as the acquirer reported it
    auth_code: str | None = None
    reason: str | None = None


@app.post("/internal/payments/{pid}/reconcile", include_in_schema=False)
def reconcile(pid: str, body: ReconcileIn, x_internal_token: str = Header(default="")):
    """Figure 14 step 10: UNKNOWN to SUCCEEDED / FAILED. spg-worker has already checked the acquirer's signature."""
    if not secrets.compare_digest(x_internal_token, INTERNAL):
        fail(401, "unauthorized", "caller not trusted")
    with closing(db()) as c, c:
        p = load(c, pid)
        if p["state"] != "UNKNOWN":
            fail(409, "not_unknown", f"Payment is {p['state']}, not UNKNOWN")
        if body.result == "approved":
            p = succeed(c, pid, body.auth_code, "spg-worker", "reconcile")
        else:
            p = decline(c, pid, body.reason or "acquirer_has_no_record", "spg-worker")
            tr(c, pid, 14, 10)
        return public_view(c, p)


@app.post("/internal/sweep", include_in_schema=False)
def sweep_now(x_internal_token: str = Header(default="")):
    """Run the sweep now instead of waiting for the timer (operators and tests). Internal callers only."""
    if not secrets.compare_digest(x_internal_token, INTERNAL):
        fail(401, "unauthorized", "caller not trusted")
    return {"changed": sweep_once()}


# ================================================================== demo merchant (plays the shop's own server)
class BuyIn(BaseModel):
    amount_cents: int


MERCHANT_INBOX: list[dict] = []


@app.post("/demo/buy")
async def demo_buy(b: BuyIn):
    raw = json.dumps({"amount_cents": b.amount_cents, "currency": "SGD",
                      "order_reference": "ORD-" + secrets.token_hex(3).upper(),
                      "payment_methods": ["card", "paynow"], "return_url": f"{config.API_ORIGIN}/"}).encode()
    m = MERCHANTS[config.DEMO_API_KEY]
    async with httpx.AsyncClient() as client:
        r = await client.post(f"{config.API_ORIGIN}/v1/payment_sessions", content=raw,
                              headers=merchant_headers(m["secret"], raw, idem=str(uuid.uuid4())))
    if r.status_code != 201:
        return JSONResponse(r.json(), status_code=r.status_code)
    return r.json()


class DemoRefundIn(BaseModel):
    payment_id: str
    amount_cents: int


@app.post("/demo/refund")
async def demo_refund(b: DemoRefundIn):
    raw = json.dumps({"payment_id": b.payment_id, "amount_cents": b.amount_cents}).encode()
    m = MERCHANTS[config.DEMO_API_KEY]
    async with httpx.AsyncClient() as client:
        r = await client.post(f"{config.API_ORIGIN}/v1/refunds", content=raw, timeout=30,
                              headers=merchant_headers(m["secret"], raw, idem="rf-" + uuid.uuid4().hex[:10]))
    return JSONResponse(r.json(), status_code=r.status_code)


@app.post("/demo/webhook")
async def demo_webhook(request: Request):
    """The shop's webhook endpoint: verifies SPG's HMAC-SHA256 signature before trusting the event (Figure 14)."""
    raw = await request.body()
    ts = request.headers.get("spg-timestamp", "0")
    secret = MERCHANTS[config.DEMO_API_KEY]["webhook_secret"]
    ok = (ts.isdigit() and abs(time.time() - int(ts)) < SIGNATURE_WINDOW
          and hmac_ok(secret, ts.encode() + b"." + raw, request.headers.get("spg-signature", "")))
    event = json.loads(raw)
    MERCHANT_INBOX.insert(0, {"type": event["type"], "payment_id": event["data"]["payment_id"],
                              "state": event["data"]["state"], "verified": ok, "at": event["created"]})
    del MERCHANT_INBOX[20:]
    if not ok:
        fail(400, "signature_invalid", "The webhook signature does not match.")
    return {"received": True}


@app.get("/demo/orders")
def demo_orders():
    with closing(db()) as c:
        rows = c.execute("SELECT * FROM payment WHERE merchant_id=? ORDER BY created_at DESC LIMIT 15",
                         (config.DEMO_MERCHANT_ID,)).fetchall()
        orders = [public_view(c, dict(r)) for r in rows]
        total = c.execute("SELECT COALESCE(SUM(amount_cents - refunded_cents),0) FROM payment "
                          "WHERE merchant_id=? AND state IN ('SUCCEEDED','REFUNDED')", (config.DEMO_MERCHANT_ID,)).fetchone()[0]
    return {"orders": orders, "webhooks": MERCHANT_INBOX, "paid_total_cents": total}


# ================================================================== security panel data + tamper demos
@app.get("/api/config")
def ui_config():
    return {"vault_origin": config.VAULT_ORIGIN, "bank_app_url": config.BANK_APP_URL, "demo": config.DEMO_MODE}


def internal_get(url: str):
    try:
        return httpx.get(url, headers={"X-Internal-Token": INTERNAL}, timeout=5).json()
    except (httpx.HTTPError, ValueError):
        return None


@app.get("/api/security", **DEMO)
def security_overview():
    with closing(db()) as c:
        rows = c.execute("SELECT * FROM payment ORDER BY created_at DESC LIMIT 10").fetchall()
        payments = [{"id": r["id"], "amount_cents": r["amount_cents"], "state": r["state"], "method": r["method"],
                     "version": r["version"], "integrity_mac": r["integrity_mac"], "integrity_ok": mac_ok(r)}
                    for r in rows]
        chain = verify_chain(c)
        events = [dict(r) for r in c.execute("SELECT * FROM audit_event ORDER BY seq DESC LIMIT 15").fetchall()]
        hooks = [dict(r) | {"payload": None} for r in c.execute(
            "SELECT id, payment_id, event_type, attempts, last_status, state FROM webhook_delivery "
            "ORDER BY created_at DESC LIMIT 8").fetchall()]
    return {"payments": payments, "audit": chain, "events": events, "webhooks": hooks,
            "vault": internal_get(f"{config.VAULT_ORIGIN}/debug/rows") or [],
            "acquirer": internal_get(f"{config.ACQUIRER_URL}/debug/auths") or []}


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
            fail(404, "not_found", "audit log is empty")
        data = json.loads(row["data"])
        data["amount_cents"] = 1
        c.execute("UPDATE audit_event SET data=? WHERE seq=?", (json.dumps(data, sort_keys=True), row["seq"]))
    return {"ok": True, "message": f"Audit entry {row['seq']} edited directly in the database"}


@app.post("/api/demo/reset", **DEMO)
def reset_demo():
    with closing(db()) as c, c:
        for t in ("payment", "payment_event", "risk_assessment", "receipt", "refund", "review_case",
                  "webhook_delivery", "email_outbox", "trace", "audit_event"):
            c.execute(f"DELETE FROM {t}")
        c.execute("DELETE FROM sqlite_sequence WHERE name IN ('audit_event','payment_event','risk_assessment','trace')")
    MERCHANT_INBOX.clear()
    for url in (f"{config.VAULT_ORIGIN}/debug/reset", f"{config.ACQUIRER_URL}/debug/reset"):
        try:
            httpx.post(url, headers={"X-Internal-Token": INTERNAL}, timeout=5)
        except httpx.HTTPError:
            pass
    return {"ok": True}


@app.get("/api/dev/authenticator", **DEMO)
def authenticator_data():
    """Demo mode only: shows the analyst's current TOTP code, standing in for the phone's authenticator app."""
    d = staff.dev_authenticator()
    d["qr_image"] = segno.make(d["otpauth_uri"], error="m").svg_data_uri(scale=4)
    return d


@app.get("/api/dev/inbox", **DEMO)
def dev_inbox():
    """Demo mode only: the emails the system sent (the TD's development mail catcher, Mailpit)."""
    with closing(db()) as c:
        return [dict(r) for r in c.execute("SELECT * FROM email_outbox ORDER BY id DESC LIMIT 20")]


# ================================================================== pages
def page(name: str) -> FileResponse:
    return FileResponse(config.WEB / name)


@app.get("/")
def store():
    return page("store.html")


@app.get("/verify")
def verify_page():
    return page("verify.html")


@app.get("/backoffice")
def backoffice_page(request: Request):
    try:
        require_analyst(request)
    except StarletteHTTPException:   # not signed in (or not an analyst): go to the sign-in page first
        return RedirectResponse("/login?next=/backoffice", status_code=303)
    return page("backoffice.html")


@app.get("/login")
def login_page():
    return page("login.html")


@app.get("/security", **DEMO)
def security_page():
    return page("security.html")


@app.get("/dev/authenticator", **DEMO)
def authenticator_page():
    return page("authenticator.html")


@app.get("/dev/inbox", **DEMO)
def inbox_page():
    return page("inbox.html")


@app.get("/health")
def health():
    return {"ok": True}


@app.get("/favicon.ico", include_in_schema=False)
def favicon():
    return RedirectResponse("/static/favicon.svg")
