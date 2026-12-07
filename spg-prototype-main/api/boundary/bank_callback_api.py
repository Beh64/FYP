"""BankCallbackApi: receives the bank's signed PayNow callback (Figure 17).

    POST /callbacks/paynow    {ref, amount_cents, bank_txn_id} with a Bank-Signature header (ECDSA P-256)

The body is passed on exactly as received, because the signature is over those bytes."""
from fastapi import APIRouter, Header, Request
from starlette.concurrency import run_in_threadpool

from api.controller.pay_now_controller import PayNowController
from common import trace


class BankCallbackApi:
    def __init__(self):
        self.router = APIRouter()
        self.router.add_api_route("/callbacks/paynow", self.receive, methods=["POST"])

    async def receive(self, request: Request, bank_signature: str = Header(default="", alias="Bank-Signature")):
        """The Simulated Bank's signed callback. Figure 17 steps 13 and 22."""
        raw = await request.body()
        paid = await run_in_threadpool(PayNowController.handle_callback, raw, bank_signature, trace.Arrows().add(17, 13))
        trace.record_for_payment(paid["id"], 17, 22)
        return paid
