"""The vault's internal HTTP API, called by spg-api only (the internal token header stands in for mutual TLS).

    GET  /tokens/{token}/info   what spg-api may know about a token (never the card number)
    POST /authorise             authorise(token, amount, nonce) through the acquirer, once
    POST /refund                a refund through the acquirer
    GET  /debug/rows, POST /debug/reset   for the security demo page

No card data is shown or stored here; the work is VaultController's."""
import secrets

from fastapi import APIRouter, Header
from pydantic import BaseModel

from common import config
from common.errors import fail
from vault.controller.vault_controller import VaultController


class AuthorizeIn(BaseModel):
    token: str
    payment_ref: str
    amount_cents: int
    currency: str
    nonce: str


class RefundIn(BaseModel):
    payment_ref: str
    amount_cents: int


def require_internal(token: str) -> None:
    if not secrets.compare_digest(token or "", config.secret("internal_token").hex()):
        fail(401, "unauthorized", "caller not trusted")


def build_router(vault: VaultController) -> APIRouter:
    router = APIRouter()

    @router.get("/tokens/{token}/info")
    def token_info(token: str, x_internal_token: str = Header(default="")):
        """What spg-api may know about a token: never the card number. spg-api asks instead of trusting the browser."""
        require_internal(x_internal_token)
        return vault.card_info(token)

    @router.post("/authorise")
    def authorise(req: AuthorizeIn, x_internal_token: str = Header(default="")):
        """authorise(token, amount, nonce): returns {result: approved|declined|no_reply, auth_code, reason, events}."""
        require_internal(x_internal_token)
        return vault.authorise(req.token, req.payment_ref, req.amount_cents, req.currency)

    @router.post("/refund")
    def refund(req: RefundIn, x_internal_token: str = Header(default="")):
        require_internal(x_internal_token)
        return vault.refund(req.payment_ref, req.amount_cents)

    @router.get("/debug/rows")
    def rows(x_internal_token: str = Header(default="")):
        """For the security demo page: shows what is actually stored (no plaintext exists)."""
        require_internal(x_internal_token)
        return vault.stored_rows()

    @router.post("/debug/reset")
    def reset(x_internal_token: str = Header(default="")):
        require_internal(x_internal_token)
        vault.reset()
        return {"ok": True}

    return router
