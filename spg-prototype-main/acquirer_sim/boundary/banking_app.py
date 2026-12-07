"""BankingApp: the simulated banking app that scans a PayNow QR code (web/bankapp.html; Figure 17).

    GET  /app        the page
    POST /app/scan   check the QR code's CRC-16, amount and expiry, and show the payer what they are about to pay
    POST /app/pay    the payer confirmed: send SPG the signed callback (POST /callbacks/paynow, ECDSA-signed)

It belongs to the Simulated Bank, which is outside SPG. It runs in the acquirer's process (port 8002)."""
import json
import secrets
import time
from functools import lru_cache

import httpx
from fastapi import APIRouter, HTTPException
from fastapi.responses import HTMLResponse
from pydantic import BaseModel

from acquirer_sim import ledger
from common import config, emvqr
from common.crypto import ecdsa_sign


@lru_cache
def _signing_key():
    return config.private_key("acquirer_ecdsa_p256")


class ScanIn(BaseModel):
    payload: str


class BankingApp:
    def __init__(self):
        self.router = APIRouter()
        self.router.add_api_route("/app", self.show, methods=["GET"], response_class=HTMLResponse)
        self.router.add_api_route("/app/scan", self.scan, methods=["POST"])
        self.router.add_api_route("/app/pay", self.pay, methods=["POST"])

    def show(self) -> str:
        return (config.WEB / "bankapp.html").read_text(encoding="utf-8")

    def scan(self, s: ScanIn) -> dict:
        """Scan the QR code in the banking app: check CRC-16, amount and expiry. Figure 17 steps 10 and 11."""
        return self.check_qr(s.payload)

    def check_qr(self, payload: str) -> dict:
        """check_qr(): CRC-16, amount and expiry. Figure 17 step 11."""
        try:
            qr = emvqr.parse(payload)
        except ValueError as e:
            raise HTTPException(400, str(e))
        if qr["expiry"] and qr["expiry"] < time.strftime("%Y%m%d"):
            raise HTTPException(400, "This QR code has expired")
        return qr

    def pay(self, s: ScanIn):
        """The payer confirmed: send SPG the signed callback. Figure 17 steps 12 and 13."""
        qr = self.check_qr(s.payload)
        txn = "btx_" + secrets.token_hex(5)
        raw = json.dumps({"ref": qr["reference"], "amount_cents": qr["amount_cents"], "bank_txn_id": txn},
                         sort_keys=True).encode()
        try:
            r = httpx.post(f"{config.API_ORIGIN}/callbacks/paynow", content=raw, timeout=20,
                           headers={"Content-Type": "application/json", "Bank-Signature": ecdsa_sign(_signing_key(), raw)})
        except httpx.HTTPError:
            raise HTTPException(502, "Could not reach SPG")
        if r.status_code >= 400:
            err = r.json().get("error", {}) if r.headers.get("content-type", "").startswith("application/json") else {}
            raise HTTPException(r.status_code, err.get("message", "SPG refused the payment"))
        ledger.record_paynow(qr["reference"].split(".")[0], qr["amount_cents"], txn)
        return r.json()
