"""OutcomePage: the payment outcome screen (web/outcome.html; Figures 12 and 17).

    GET /checkout/{session}/outcome    the page
    GET /checkout/{session}/status     what the checkout and outcome pages poll: state, fraud check, step list, receipt"""
from fastapi import APIRouter
from fastapi.responses import FileResponse

from api.controller.payment_controller import PaymentController
from common import config, trace


class OutcomePage:
    def __init__(self):
        self.router = APIRouter()
        self.router.add_api_route("/checkout/{pid}/status", self.status, methods=["GET"])
        self.router.add_api_route("/checkout/{pid}/outcome", self.show, methods=["GET"])

    def status(self, pid: str):
        """get_status(session): payment ids are unguessable; no card number or secret is included."""
        out = PaymentController.get_status(pid)
        if out["state"] == "SUCCEEDED" and out["method"] == "card":
            trace.record_for_payment(pid, 12, 28)      # the page, with the signed receipt, goes back to the customer
        return out

    def show(self, pid: str):
        """The outcome page. Figure 12 step 25 (a card payment)."""
        PaymentController.open_outcome(pid)
        return FileResponse(config.WEB / "outcome.html")
