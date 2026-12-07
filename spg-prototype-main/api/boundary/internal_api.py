"""The internal routes spg-worker and operators call (the internal token header stands in for mutual TLS).

    POST /internal/payments/{id}/reconcile   spg-worker's answer for an UNKNOWN payment (signature already checked)
    POST /internal/sweep                     run the sweeper now instead of waiting for the timer"""
import secrets

from fastapi import APIRouter, Header
from pydantic import BaseModel

from api.controller.payment_controller import PaymentController
from common import config
from common.errors import fail

router = APIRouter()


class ReconcileIn(BaseModel):
    result: str            # approved | declined | not_found, as the acquirer reported it
    auth_code: str | None = None
    reason: str | None = None


def _require_internal(token: str) -> None:
    if not secrets.compare_digest(token, config.secret("internal_token").hex()):
        fail(401, "unauthorized", "caller not trusted")


@router.post("/internal/payments/{pid}/reconcile", include_in_schema=False)
def reconcile(pid: str, body: ReconcileIn, x_internal_token: str = Header(default="")):
    """UNKNOWN to SUCCEEDED / FAILED. spg-worker has already checked the acquirer's signature. Figure 16 step 16."""
    _require_internal(x_internal_token)
    return PaymentController.apply_final_result(pid, body.result, body.auth_code, body.reason)


@router.post("/internal/sweep", include_in_schema=False)
def sweep_now(x_internal_token: str = Header(default="")):
    """Run the sweep now instead of waiting for the timer (operators and tests). Internal callers only."""
    _require_internal(x_internal_token)
    return {"changed": PaymentController.sweep_once()}
