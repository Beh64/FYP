"""spg-vault: the only service that ever sees a card number (tech doc 6.3, 7.5, Figure 20).

* Serves the card-field iframe, so card numbers go from the browser straight to the vault and never pass
  through spg-api or the merchant.
* POST /tokens: Luhn + test-BIN check, newDataKey() from the Key Manager, ciphertext = AES-256-GCM(DEK, PAN, nonce),
  fingerprint = HMAC-SHA256(k_fp, PAN); returns tok_... + last4 + brand. The CVC is kept in memory for 60 seconds.
* POST /authorise (internal): unwrap(wrapped DEK, KEK version), decrypt the PAN in memory only, send the
  authorisation request to the Simulated Acquirer, verify the acquirer's ECDSA P-256 signature and nonce, wipe the
  PAN and CVC, and return approved / declined / no_reply.

The CVC is held for 60 seconds as the TD says. A payment that is authorised later (after a step-up code, or after an
analyst approves it) is therefore authorised without a CVC, as a stored-credential payment.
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
from pydantic import BaseModel

from common import acquirer_reply, config
from common.crypto import b64, card_brand, hmac_sha256, luhn_ok, unb64
from common.headers import add_security_headers
from common.keymanager import KeyManager

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import os

config.ensure_keys()
KEYS = KeyManager({config.key_ids()["kek"]: config.secret("kek_v1")}, config.key_ids()["kek"])
FP_KEY = config.secret("fingerprint_key")
INTERNAL = config.secret("internal_token").hex()
ACQUIRER_PUB = config.public_key("acquirer_ecdsa_p256")
DB = config.DATA / "vault.db"

CVC_TTL = 60
_cvc: dict[str, tuple[str, float]] = {}   # token -> (cvc, expires_at); memory only, never written to disk

app = FastAPI(title="spg-vault")
# Only the checkout page (spg-api's origin) may put the card fields in a frame, so no other site can overlay them.
add_security_headers(app, f"frame-ancestors {config.API_ORIGIN}; base-uri 'none'; object-src 'none'", frame_options=None)


def db() -> sqlite3.Connection:
    c = sqlite3.connect(DB, timeout=10)
    c.row_factory = sqlite3.Row
    return c


with closing(db()) as c:
    c.execute("""CREATE TABLE IF NOT EXISTS card_token (
        token TEXT PRIMARY KEY, last4 TEXT, brand TEXT, exp TEXT, fingerprint TEXT,
        ciphertext BLOB, nonce BLOB, wrapped_dek BLOB, kek_version TEXT, created_at REAL, used_for TEXT, flow TEXT)""")
    c.commit()


def require_internal(token: str) -> None:
    if not secrets.compare_digest(token or "", INTERNAL):
        raise HTTPException(401, "caller not trusted")


# ------------------------------------------------------------------ card fields iframe
@app.get("/fields", response_class=HTMLResponse)
def fields():
    return (config.WEB / "vault_fields.html").read_text(encoding="utf-8").replace("{{API_ORIGIN}}", config.API_ORIGIN)


class CardIn(BaseModel):
    pan: str
    exp: str
    cvc: str


@app.post("/tokens")
def tokenise(card: CardIn):
    pan = card.pan.replace(" ", "").replace("-", "")
    if not luhn_ok(pan):
        raise HTTPException(400, "Card number is not valid.")
    if pan not in config.TEST_CARDS:   # the test-BIN allow-list
        raise HTTPException(400, "Only published test cards are accepted in this sandbox.")
    if not (card.cvc.isdigit() and len(card.cvc) in (3, 4)):
        raise HTTPException(400, "Security code must be 3 or 4 digits.")

    token = "tok_" + secrets.token_urlsafe(12)
    dek, wrapped, kek_version = KEYS.new_data_key()                    # Key Manager: newDataKey()
    nonce = os.urandom(12)                                              # 96-bit nonce; every DEK is new, so never reused
    ciphertext = AESGCM(dek).encrypt(nonce, pan.encode(), token.encode())   # token as AAD binds it to this row
    del dek                                                             # discard the plain DEK
    fingerprint = hmac_sha256(FP_KEY, pan.encode())
    flow = [[10, 7], [10, 8], [10, 9], [20, 1], [20, 2], [20, 3], [20, 4], [20, 5], [20, 6], [20, 7]]
    with closing(db()) as c:
        c.execute("INSERT INTO card_token VALUES (?,?,?,?,?,?,?,?,?,?,?,?)", (
            token, pan[-4:], card_brand(pan), card.exp, fingerprint, ciphertext, nonce, wrapped, kek_version,
            time.time(), None, json.dumps(flow)))
        c.commit()
    _cvc[token] = (card.cvc, time.time() + CVC_TTL)
    return {"token": token, "last4": pan[-4:], "brand": card_brand(pan)}


@app.get("/tokens/{token}/info")
def token_info(token: str, x_internal_token: str = Header(default="")):
    """What spg-api may know about a token: never the card number. spg-api asks instead of trusting the browser."""
    require_internal(x_internal_token)
    with closing(db()) as c:
        row = c.execute("SELECT last4, brand, fingerprint, flow FROM card_token WHERE token=?", (token,)).fetchone()
    if not row:
        raise HTTPException(404, "unknown token")
    return {"last4": row["last4"], "brand": row["brand"], "fingerprint": row["fingerprint"],
            "flow": json.loads(row["flow"])}


# ------------------------------------------------------------------ authorisation (internal)
class AuthorizeIn(BaseModel):
    token: str
    payment_ref: str
    amount_cents: int
    currency: str
    nonce: str


@app.post("/authorise")
def authorise(req: AuthorizeIn, x_internal_token: str = Header(default="")):
    """authorise(token, amount, nonce): returns {result: approved|declined|no_reply, auth_code, reason, events}."""
    require_internal(x_internal_token)
    events = ["authorise"]
    with closing(db()) as c, c:
        c.execute("BEGIN IMMEDIATE")
        row = c.execute("SELECT * FROM card_token WHERE token=?", (req.token,)).fetchone()
        if not row:
            raise HTTPException(404, "unknown token")
        if row["used_for"] not in (None, req.payment_ref):   # one token pays for one payment
            raise HTTPException(409, "this card token already belongs to another payment")
        c.execute("UPDATE card_token SET used_for=? WHERE token=?", (req.payment_ref, req.token))
    cvc, exp_at = _cvc.pop(req.token, (None, 0))
    if exp_at < time.time():
        cvc = None   # held for 60 s only: this is a stored-credential authorisation

    try:
        dek = KEYS.unwrap(row["wrapped_dek"], row["kek_version"])                      # unwrap(wrapped DEK, KEK version)
        events.append("unwrap")
        pan = AESGCM(dek).decrypt(row["nonce"], row["ciphertext"], req.token.encode()).decode()   # in memory only
        events.append("decrypt")
    except (InvalidTag, ValueError):
        raise HTTPException(500, "stored card data failed its integrity check")
    finally:
        dek = None

    acquirer_nonce = secrets.token_hex(16)
    body = {"pan": pan, "exp": row["exp"], "cvc": cvc, "amount_cents": req.amount_cents, "currency": req.currency,
            "payment_ref": req.payment_ref, "nonce": acquirer_nonce}
    try:
        events.append("request")
        r = httpx.post(f"{config.ACQUIRER_URL}/authorise", json=body, headers={"X-Internal-Token": INTERNAL},
                       timeout=config.ACQUIRER_TIMEOUT)
        r.raise_for_status()
        raw = r.json()
    except (httpx.HTTPError, ValueError):
        raw = None
    finally:
        pan = cvc = body = None   # wipe the card number and CVC straight away

    reply = acquirer_reply.verify(ACQUIRER_PUB, raw, acquirer_nonce) if raw else None
    if reply is None or reply.get("payment_ref") != req.payment_ref or reply.get("amount_cents") != req.amount_cents:
        # no reply in time, or a reply that is not genuine: SPG must not guess, it reconciles (never re-submits)
        return {"result": "no_reply", "auth_code": None, "reason": "no_valid_reply" if raw else "timeout",
                "events": events}
    events += ["reply", "verified"]
    return {"result": reply["result"], "auth_code": reply.get("auth_code"), "reason": reply.get("reason"),
            "events": events}


class RefundIn(BaseModel):
    payment_ref: str
    amount_cents: int


@app.post("/refund")
def refund(req: RefundIn, x_internal_token: str = Header(default="")):
    """Sends a refund to the acquirer and returns its verified answer (tech doc 7.11.8)."""
    require_internal(x_internal_token)
    nonce = secrets.token_hex(16)
    try:
        r = httpx.post(f"{config.ACQUIRER_URL}/refund", headers={"X-Internal-Token": INTERNAL}, timeout=10,
                       json={"payment_ref": req.payment_ref, "amount_cents": req.amount_cents, "nonce": nonce})
        raw = r.json()
    except (httpx.HTTPError, ValueError):
        return {"result": "no_reply", "reason": "timeout"}
    reply = acquirer_reply.verify(ACQUIRER_PUB, raw, nonce)
    if not reply:
        return {"result": "no_reply", "reason": "no_valid_reply"}
    return {"result": reply["result"], "reason": reply.get("reason"), "refund_ref": reply.get("refund_ref")}


# ------------------------------------------------------------------ demo inspection (internal)
@app.get("/debug/rows")
def rows(x_internal_token: str = Header(default="")):
    """For the security demo page: shows what is actually stored (no plaintext exists)."""
    require_internal(x_internal_token)
    with closing(db()) as c:
        out = c.execute("SELECT token,last4,brand,ciphertext,nonce,wrapped_dek,kek_version FROM card_token "
                        "ORDER BY created_at DESC LIMIT 10").fetchall()
    return [{"token": r["token"], "last4": r["last4"], "brand": r["brand"], "kek_version": r["kek_version"],
             "ciphertext": b64(r["ciphertext"]), "nonce": b64(r["nonce"]), "wrapped_dek": b64(r["wrapped_dek"])}
            for r in out]


@app.post("/debug/reset")
def reset(x_internal_token: str = Header(default="")):
    require_internal(x_internal_token)
    with closing(db()) as c:
        c.execute("DELETE FROM card_token")
        c.commit()
    _cvc.clear()
    return {"ok": True}


@app.get("/health")
def health():
    return {"ok": True}
