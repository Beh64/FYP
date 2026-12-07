"""StepUpPage: the 'Confirm it's you' screen (the step-up view of web/checkout.html; Figure 13).

    POST /checkout/{session}/verify    the 6-digit code from the email"""
from fastapi import APIRouter
from pydantic import BaseModel

from api.controller.step_up_controller import StepUpController
from common import trace


class CodeIn(BaseModel):
    session_token: str
    code: str


class StepUpPage:
    def __init__(self):
        self.router = APIRouter()
        self.router.add_api_route("/checkout/{pid}/verify", self.verify_code, methods=["POST"])

    def verify_code(self, pid: str, body: CodeIn):
        """Enter the 6-digit code. Figure 13 step 13."""
        trace.record_for_payment(pid, 13, 13)
        return StepUpController.verify_code(pid, body.session_token, body.code)
