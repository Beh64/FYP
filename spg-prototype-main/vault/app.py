"""spg-vault: the only service that ever sees a card number (tech doc 6.3, Figures 11 and 12).

Wiring only. The classes are in vault/:

    boundary/card_field_frame.py     CardFieldFrame: the card box (GET /fields) and POST /tokens
    boundary/vault_api.py            the internal API spg-api calls (info, authorise, refund, debug)
    controller/vault_controller.py   VaultController: tokenise, card_info, authorise, verify_reply
    entity/card_token.py             CardToken: the encrypted card row in vault.db
"""
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from common import config
from common.errors import ApiError
from common.headers import add_security_headers
from vault.boundary.card_field_frame import CardFieldFrame
from vault.boundary.vault_api import build_router
from vault.controller.vault_controller import VaultController
from vault.entity.card_token import CardToken

config.ensure_keys()
CardToken.ensure_table()
vault = VaultController()

app = FastAPI(title="spg-vault")
# Only the checkout page (spg-api's origin) may put the card fields in a frame, so no other site can overlay them.
add_security_headers(app, f"frame-ancestors {config.API_ORIGIN}; base-uri 'none'; object-src 'none'", frame_options=None)


@app.exception_handler(ApiError)
async def vault_error(_req: Request, exc: ApiError):
    """The vault answers errors as {"detail": "message"}, which is what the card box's script reads."""
    return JSONResponse({"detail": exc.detail["message"]}, status_code=exc.status_code)


app.include_router(CardFieldFrame(vault).router)
app.include_router(build_router(vault))


@app.get("/health")
def health():
    return {"ok": True}
