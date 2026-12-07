"""ReviewConsole: the fraud analyst's review queue (web/backoffice.html; Figure 15).

    GET  /backoffice                          the page (signed-out visitors are sent to the sign-in page)
    GET  /backoffice/reviews?status=HELD      the queue, masked card only
    POST /backoffice/reviews/{id}/decision    Approve or Reject with a written reason

Every call checks the ANALYST role and an MFA-backed session on the server, through IdentityAccessController."""
from fastapi import APIRouter, Depends, Request
from fastapi.responses import FileResponse, RedirectResponse
from pydantic import BaseModel

from api.controller.identity_access_controller import IdentityAccessController
from api.controller.review_controller import ReviewController
from common import config, trace
from common.errors import ApiError


class DecisionIn(BaseModel):
    decision: str
    reason: str


def _analyst(request: Request, arrows: trace.Arrows, arrow: tuple[int, int]) -> dict:
    return IdentityAccessController.require_analyst(request.cookies.get(IdentityAccessController.COOKIE), arrows, arrow)


def _queue_access(request: Request):
    """Checked before the request is read further, so a signed-out caller always gets 401."""
    arrows = trace.Arrows().add(15, 1)
    return _analyst(request, arrows, (15, 2)), arrows


def _decision_access(request: Request):
    arrows = trace.Arrows().add(15, 9)
    return _analyst(request, arrows, (15, 10)), arrows


class ReviewConsole:
    def __init__(self):
        self.router = APIRouter()
        add = self.router.add_api_route
        add("/backoffice", self.show, methods=["GET"])
        add("/backoffice/reviews", self.open_queue, methods=["GET"])
        add("/backoffice/reviews/{rid}/decision", self.decide, methods=["POST"])

    def show(self, request: Request):
        try:
            IdentityAccessController.require_analyst(request.cookies.get(IdentityAccessController.COOKIE))
        except ApiError:   # not signed in (or not an analyst): go to the sign-in page first
            return RedirectResponse("/login?next=/backoffice", status_code=303)
        return FileResponse(config.WEB / "backoffice.html")

    def open_queue(self, status: str = "HELD", access=Depends(_queue_access)):
        """Open the review queue. Figure 15 steps 1 to 3."""
        _staff, arrows = access
        return ReviewController.list_held(status, arrows)

    def decide(self, rid: str, d: DecisionIn, access=Depends(_decision_access)):
        """Approve or Reject with a written reason. Figure 15 step 9."""
        staff, arrows = access
        return ReviewController.decide(rid, d.decision, d.reason, staff["email"], arrows)
