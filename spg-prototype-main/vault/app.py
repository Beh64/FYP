"""spg-vault: the only service that ever sees a card number.

* Serves the card-field iframe, so card numbers go from the browser straight to
  the vault and never pass through spg-api or the merchant.
* Tokenises: checks the card, encrypts the number with AES-256-GCM under a
  fresh data key, wraps that key with the master key (KEK), returns a token.
* Authorises: decrypts in memory only and asks the bank to place a hold; the
  bank's signed reply goes back to spg-api untouched. Then forgets the card number.
* The CVC is never written to disk; it is held in memory for 2 minutes.
"""
from __future__ import annotations

import secrets
import sqlite3
import time
from contextlib import closing

import httpx
from fastapi import FastAPI, Header, HTTPException
from fastapi.responses import HTMLResponse
from pydantic import BaseModel

from common import config
from common.crypto import (InvalidTag, b64, card_brand, decrypt_envelope,
                           encrypt_envelope, hmac_sha256, luhn_ok)
from common.headers import add_security_headers

config.ensure_keys()
KEK = config.secret("kek_v1")
KEK_VERSION = config.key_ids()["kek"]
FP_KEY = config.secret("fingerprint_key")
INTERNAL = config.secret("internal_token").hex()
DB = config.DATA / "vault.db"

CVC_TTL = 120
_cvc: dict[str, tuple[str, float]] = {}   # token -> (cvc, expires_at); memory only

app = FastAPI(title="spg-vault")
# Only the checkout page (spg-api's origin) may put the card fields in a frame, so no other site can overlay them.
add_security_headers(app, f"frame-ancestors {config.API_ORIGIN}; base-uri 'none'; object-src 'none'", frame_options=None)


def db() -> sqlite3.Connection:
    c = sqlite3.connect(DB)
    c.row_factory = sqlite3.Row
    return c


with closing(db()) as c:
    c.execute("""CREATE TABLE IF NOT EXISTS card_token (
        token TEXT PRIMARY KEY, last4 TEXT, brand TEXT, exp TEXT, fingerprint TEXT,
        ciphertext BLOB, nonce BLOB, wrapped_dek BLOB, kek_version TEXT, created_at REAL)""")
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
    if pan not in config.TEST_CARDS:
        raise HTTPException(400, "Only published test cards are accepted in this sandbox.")
    if not (card.cvc.isdigit() and len(card.cvc) in (3, 4)):
        raise HTTPException(400, "Security code must be 3 or 4 digits.")

    token = "tok_" + secrets.token_urlsafe(12)
    env = encrypt_envelope(KEK, pan.encode(), aad=token.encode())
    with closing(db()) as c:
        c.execute("INSERT INTO card_token VALUES (?,?,?,?,?,?,?,?,?,?)", (
            token, pan[-4:], card_brand(pan), card.exp, hmac_sha256(FP_KEY, pan.encode()),
            env["ciphertext"], env["nonce"], env["wrapped_dek"], KEK_VERSION, time.time()))
        c.commit()
    _cvc[token] = (card.cvc, time.time() + CVC_TTL)
    return {"token": token, "last4": pan[-4:], "brand": card_brand(pan)}


# ------------------------------------------------------------------ authorisation (internal)
class AuthorizeIn(BaseModel):
    token: str
    payment_ref: str
    amount_cents: int
    currency: str
    nonce: str


@app.post("/authorise")
def authorise(req: AuthorizeIn, x_internal_token: str = Header(default="")):
    """Asks the bank to place a hold for a card payment. Returns the bank's signed reply untouched,
    so spg-api checks the bank's signature itself."""
    require_internal(x_internal_token)
    with closing(db()) as c:
        row = c.execute("SELECT * FROM card_token WHERE token=?", (req.token,)).fetchone()
    if not row:
        raise HTTPException(404, "unknown token")
    cvc, exp_at = _cvc.pop(req.token, (None, 0))
    if not cvc or exp_at < time.time():
        raise HTTPException(409, "security code expired; please re-enter the card")

    try:
        pan = decrypt_envelope(KEK, row["ciphertext"], row["nonce"], row["wrapped_dek"], req.token.encode()).decode()
    except InvalidTag:
        raise HTTPException(500, "stored card data failed its integrity check")
    trace = ["Vault unwrapped the data key and decrypted the card number in memory only"]

    body = {"pan": pan, "exp": row["exp"], "cvc": cvc, "amount_cents": req.amount_cents,
            "currency": req.currency, "payment_ref": req.payment_ref, "nonce": req.nonce}
    try:
        r = httpx.post(f"{config.BANK_URL}/authorise", json=body, headers={"X-Internal-Token": INTERNAL}, timeout=10)
        r.raise_for_status()
        bank = r.json()
    except httpx.HTTPError:
        bank = None
    finally:
        pan = cvc = body = None   # drop references to the card data straight away
    trace += ["Hold requested from the Simulated Bank (internal channel; mutual TLS in the full design)",
              "Card number and security code discarded from memory"]
    return {"bank": bank, "fingerprint": row["fingerprint"], "last4": row["last4"], "brand": row["brand"],
            "trace": trace}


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
