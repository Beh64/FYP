"""CardFieldFrame: the card box served by spg-vault inside the checkout (tech doc 6.3, Figure 11;
web/vault_fields.html).

It is served from the vault's own origin, so card numbers go from the browser straight to the vault and never pass
through spg-api or the merchant. It hands the card to VaultController and returns only the token."""
from fastapi import APIRouter
from fastapi.responses import HTMLResponse
from pydantic import BaseModel

from common import config, trace
from vault.controller.vault_controller import VaultController


class CardIn(BaseModel):
    pan: str
    exp: str
    cvc: str


class CardFieldFrame:
    def __init__(self, vault: VaultController):
        self.vault = vault
        self.router = APIRouter()
        self.router.add_api_route("/fields", self.show, methods=["GET"], response_class=HTMLResponse)
        self.router.add_api_route("/tokens", self.tokenise, methods=["POST"])

    def show(self) -> str:
        """The iframe page (web/vault_fields.html)."""
        return (config.WEB / "vault_fields.html").read_text(encoding="utf-8").replace("{{API_ORIGIN}}", config.API_ORIGIN)

    def tokenise(self, card: CardIn) -> dict:
        """POST /tokens (card no., expiry, CVC) from the isolated frame: {token, last4, brand}. Figure 11 step 1."""
        flow = trace.Arrows().add(11, 1)
        return self.vault.tokenise(card.pan, card.exp, card.cvc, flow)
