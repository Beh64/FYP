"""CheckoutPage: the hosted checkout screen (web/checkout.html; Figures 10, 12 and 17).

    GET  /checkout/{session}           the page, with the amount bound in a signed session token
    POST /checkout/{session}/confirm   press Pay: confirm(session token, card token, email)
    POST /checkout/{session}/paynow    choose PayNow

The card box on this page is a frame served by the vault (CardFieldFrame), so the card number never reaches this class."""
import json

from fastapi import APIRouter
from fastapi.responses import HTMLResponse
from pydantic import BaseModel

from api.controller.pay_now_controller import PayNowController
from api.controller.payment_controller import PaymentController
from common import config, trace


class ConfirmIn(BaseModel):
    # The last 4 digits and brand are NOT taken from the browser: the vault reports them for the token.
    session_token: str
    card_token: str
    email: str


class PayNowIn(BaseModel):
    session_token: str
    email: str | None = None


class CheckoutPage:
    def __init__(self):
        self.router = APIRouter()
        self.router.add_api_route("/checkout/{pid}", self.show, methods=["GET"])
        self.router.add_api_route("/checkout/{pid}/confirm", self.confirm, methods=["POST"])
        self.router.add_api_route("/checkout/{pid}/paynow", self.choose_paynow, methods=["POST"])

    def show(self, pid: str):
        """The checkout page, with the amount bound in a signed token. Figure 10 steps 10 and 14."""
        trace.record_for_payment(pid, 10, 10)
        data = PaymentController.open_checkout(pid)
        html = (config.WEB / "checkout.html").read_text(encoding="utf-8")
        page = HTMLResponse(html.replace("{{SPG_SESSION}}", json.dumps(data).replace("<", "\\u003c")))
        trace.record_for_payment(pid, 10, 14)
        return page

    def confirm(self, pid: str, body: ConfirmIn):
        """Press Pay (email, card token). Figure 12 step 1."""
        trace.record_for_payment(pid, 12, 1)
        return PaymentController.confirm(pid, body.session_token, body.card_token, body.email)

    def choose_paynow(self, pid: str, body: PayNowIn):
        """Choose PayNow (email). Figure 17 step 1."""
        trace.record_for_payment(pid, 17, 1)
        return PayNowController.start_paynow(pid, body.session_token, body.email)
