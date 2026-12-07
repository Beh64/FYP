"""MerchantApi: the signed REST API that merchants call (tech doc 6.13, Figure 10).

    POST /v1/payment_sessions     create a session (SPG-Key, SPG-Timestamp, SPG-Signature, Idempotency-Key)
    GET  /v1/payments/{id}        server-confirmed state (a signed request with an empty body)
    GET  /v1/payments             the merchant's latest payments
    POST /v1/refunds              refund, idempotent
    POST /v1/receipts/verify      public: check a pasted receipt and signature
    GET  /v1/receipts/{id}/verify public: check a stored receipt by id
    GET  /v1/keys/signing         public: SPG's receipt-signing public key

The class checks the headers and the shape of the body and hands the work to controllers."""
from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel
from starlette.concurrency import run_in_threadpool

from api.controller.integrity_controller import IntegrityController
from api.controller.merchant_api_controller import MerchantApiController
from api.controller.payment_controller import PaymentController
from common import trace
from common.errors import fail


class PaymentSessionIn(BaseModel):
    amount_cents: int
    currency: str = "SGD"
    order_reference: str
    payment_methods: list[str] = ["card", "paynow"]
    return_url: str | None = None


class RefundIn(BaseModel):
    payment_id: str
    amount_cents: int


class VerifyIn(BaseModel):
    receipt: dict
    signature: str


class MerchantApi:
    def __init__(self):
        self.router = APIRouter()
        add = self.router.add_api_route
        add("/v1/payment_sessions", self.create_payment_session, methods=["POST"], status_code=201)
        add("/v1/payments/{pid}", self.get_payment, methods=["GET"])
        add("/v1/payments", self.list_payments, methods=["GET"])
        add("/v1/refunds", self.create_refund, methods=["POST"])
        add("/v1/receipts/verify", self.verify_receipt, methods=["POST"])
        add("/v1/receipts/{rid}/verify", self.verify_receipt_by_id, methods=["GET"])
        add("/v1/keys/signing", self.signing_public_key, methods=["GET"])

    async def create_payment_session(self, request: Request):
        """POST /v1/payment_sessions (HMAC, Idempotency-Key). Figure 10 steps 1 and 9."""
        raw = await request.body()
        arrows = trace.Arrows().add(10, 1)        # the session does not exist yet: the arrows wait for its id
        merchant = MerchantApiController.authenticate(request.headers, raw, arrows)
        idem = request.headers.get("idempotency-key")
        if not idem:
            fail(400, "idempotency_key_required", "Idempotency-Key header required")
        try:
            body = PaymentSessionIn.model_validate_json(raw)
        except ValueError as e:
            fail(422, "invalid_request", str(e).splitlines()[0])
        session, replayed = PaymentController.create_session(merchant, idem, body, arrows)
        trace.record_for_payment(session["id"], 10, 9)
        if replayed:
            return JSONResponse(session | {"replayed": True}, status_code=200)
        return session

    async def get_payment(self, pid: str, request: Request):
        """Server-confirmed state for the merchant (a signed request with an empty body)."""
        merchant = MerchantApiController.authenticate(request.headers, b"")
        return PaymentController.get_payment(merchant, pid)

    async def list_payments(self, request: Request):
        merchant = MerchantApiController.authenticate(request.headers, b"")
        return PaymentController.list_payments(merchant)

    async def create_refund(self, request: Request):
        raw = await request.body()
        merchant = MerchantApiController.authenticate(request.headers, raw)
        idem = request.headers.get("idempotency-key")
        if not idem:
            fail(400, "idempotency_key_required", "Idempotency-Key header required")
        try:
            body = RefundIn.model_validate_json(raw)
        except ValueError as e:
            fail(422, "invalid_request", str(e).splitlines()[0])
        return await run_in_threadpool(PaymentController.refund, merchant, idem, body.payment_id, body.amount_cents)

    def verify_receipt(self, v: VerifyIn):
        """Check a pasted receipt and signature (the public verifier, wireframe Figure 33)."""
        return IntegrityController.verify_receipt(v.receipt, v.signature)

    def verify_receipt_by_id(self, rid: str):
        """Public receipt verification by receipt id (tech doc 6.13)."""
        return IntegrityController.verify_receipt_by_id(rid)

    def signing_public_key(self):
        """SPG's public key: merchants and customers use it to check receipts."""
        return IntegrityController.signing_public_key()
