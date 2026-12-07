"""The demo shop: a stand-in for a merchant's own website and server (web/store.html). Not in the sequence diagrams.

    GET  /              the shop page
    POST /demo/buy      the shop's server creates a payment session, signing the request as a merchant does
    POST /demo/refund   the shop's server asks for a refund
    POST /demo/webhook  the shop's webhook endpoint: verifies SPG's HMAC-SHA256 signature before trusting the event
    GET  /demo/orders   the shop's orders table and the webhooks it received

A module of functions with a router (no class): the shop is the Merchant Server actor, not part of SPG's own classes."""
import json
import secrets
import time
import uuid

import httpx
from fastapi import APIRouter, Request
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel

from api.controller import demo_controller
from api.controller.merchant_api_controller import SIGNATURE_WINDOW
from common import config, merchants
from common.crypto import hmac_ok
from common.errors import fail

router = APIRouter()
MERCHANT_INBOX: list[dict] = []


class BuyIn(BaseModel):
    amount_cents: int


class DemoRefundIn(BaseModel):
    payment_id: str
    amount_cents: int


@router.get("/")
def store():
    return FileResponse(config.WEB / "store.html")


@router.post("/demo/buy")
async def demo_buy(b: BuyIn):
    raw = json.dumps({"amount_cents": b.amount_cents, "currency": "SGD",
                      "order_reference": "ORD-" + secrets.token_hex(3).upper(),
                      "payment_methods": ["card", "paynow"], "return_url": f"{config.API_ORIGIN}/"}).encode()
    m = merchants.registry()[config.DEMO_API_KEY]
    async with httpx.AsyncClient() as client:
        r = await client.post(f"{config.API_ORIGIN}/v1/payment_sessions", content=raw,
                              headers=merchants.signed_headers(m["secret"], raw, idem=str(uuid.uuid4())))
    if r.status_code != 201:
        return JSONResponse(r.json(), status_code=r.status_code)
    return r.json()


@router.post("/demo/refund")
async def demo_refund(b: DemoRefundIn):
    raw = json.dumps({"payment_id": b.payment_id, "amount_cents": b.amount_cents}).encode()
    m = merchants.registry()[config.DEMO_API_KEY]
    async with httpx.AsyncClient() as client:
        r = await client.post(f"{config.API_ORIGIN}/v1/refunds", content=raw, timeout=30,
                              headers=merchants.signed_headers(m["secret"], raw, idem="rf-" + uuid.uuid4().hex[:10]))
    return JSONResponse(r.json(), status_code=r.status_code)


@router.post("/demo/webhook")
async def demo_webhook(request: Request):
    """The shop's webhook endpoint: verifies SPG's HMAC-SHA256 signature before trusting the event (Figure 16)."""
    raw = await request.body()
    ts = request.headers.get("spg-timestamp", "0")
    secret = merchants.registry()[config.DEMO_API_KEY]["webhook_secret"]
    ok = (ts.isdigit() and abs(time.time() - int(ts)) < SIGNATURE_WINDOW
          and hmac_ok(secret, ts.encode() + b"." + raw, request.headers.get("spg-signature", "")))
    event = json.loads(raw)
    MERCHANT_INBOX.insert(0, {"type": event["type"], "payment_id": event["data"]["payment_id"],
                              "state": event["data"]["state"], "verified": ok, "at": event["created"]})
    del MERCHANT_INBOX[20:]
    if not ok:
        fail(400, "signature_invalid", "The webhook signature does not match.")
    return {"received": True}


@router.get("/demo/orders")
def demo_orders():
    return {**demo_controller.orders(), "webhooks": MERCHANT_INBOX}
