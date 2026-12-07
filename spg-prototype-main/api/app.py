"""spg-api: wiring only (tech doc 6.4, 6.13). The app, the sweeper, security headers, error format and static pages;
every route belongs to a boundary class and every decision to a controller.

  Boundary (api/boundary/)             routes                                                    Figure
  MerchantApi                          /v1/payment_sessions, /v1/payments, /v1/refunds, /v1/receipts/*   10
  CheckoutPage                         GET /checkout/{id}, POST .../confirm, POST .../paynow     10, 12, 17
  StepUpPage                           POST /checkout/{id}/verify                                13
  OutcomePage                          GET /checkout/{id}/outcome, GET .../status                12, 17
  LoginPage                            /login, /auth/login, /auth/mfa, /auth/me, /auth/logout    14
  ReviewConsole                        /backoffice, /backoffice/reviews, .../decision            15
  BankCallbackApi                      POST /callbacks/paynow                                    17
  internal_api                         /internal/payments/{id}/reconcile (from spg-worker), /internal/sweep   16
  demo_shop, security_panel, dev_tools the demo shop and the demo-only pages (not in the diagrams)

The card number never reaches this service: it talks to spg-vault, which talks to the Simulated Acquirer.
The webhook and reconciliation work is done by spg-worker (worker/app.py). The classes and the arrows they draw are
listed in common/bce.py and in the README.
"""
from __future__ import annotations

import logging
import secrets
import threading
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from starlette.exceptions import HTTPException as StarletteHTTPException

from api.boundary import demo_shop, dev_tools, internal_api, security_panel
from api.boundary.bank_callback_api import BankCallbackApi
from api.boundary.checkout_page import CheckoutPage
from api.boundary.login_page import LoginPage
from api.boundary.merchant_api import MerchantApi
from api.boundary.outcome_page import OutcomePage
from api.boundary.review_console import ReviewConsole
from api.boundary.step_up_page import StepUpPage
from api.controller.identity_access_controller import IdentityAccessController
from api.controller.payment_controller import PaymentController
from common import config, schema
from common.headers import add_security_headers

log = logging.getLogger("spg-api")

config.ensure_keys()
schema.init()
IdentityAccessController.setup()      # the staff tables and the seeded demo analyst


@asynccontextmanager
async def lifespan(_app: FastAPI):
    """Runs the sweeper in the background while the service is up."""
    stop = threading.Event()

    def loop() -> None:
        while not stop.wait(config.SWEEP_SECONDS):
            try:
                PaymentController.sweep_once()
            except Exception:   # a failed sweep must never take the service down; the next one retries
                log.exception("sweeper failed")

    threading.Thread(target=loop, name="sweeper", daemon=True).start()
    yield
    stop.set()


app = FastAPI(title="spg-api", lifespan=lifespan,
              description="SPG prototype payment API (see Technical Documentation Sections 6.13 and 7)")
app.mount("/static", StaticFiles(directory=config.WEB), name="static")
# The checkout page may frame only the vault; nothing may frame our pages.
add_security_headers(app, f"frame-ancestors 'none'; frame-src {config.VAULT_ORIGIN}; base-uri 'none'; object-src 'none'")

# ------------------------------------------------------------------ one error format (tech doc 6.13)
_CODES = {400: "invalid_request", 401: "unauthorized", 403: "forbidden", 404: "not_found", 409: "conflict",
          422: "invalid_request", 429: "rate_limited", 502: "upstream_error"}


def _error(status: int, code: str, message: str) -> JSONResponse:
    return JSONResponse({"error": {"code": code, "message": message, "request_id": "req_" + secrets.token_hex(6)}},
                        status_code=status)


@app.exception_handler(StarletteHTTPException)
async def http_error(_req: Request, exc: StarletteHTTPException):
    d = exc.detail
    if isinstance(d, dict) and "code" in d:
        return _error(exc.status_code, d["code"], d["message"])
    return _error(exc.status_code, _CODES.get(exc.status_code, "error"), str(d))


@app.exception_handler(RequestValidationError)
async def validation_error(_req: Request, exc: RequestValidationError):
    first = exc.errors()[0] if exc.errors() else {}
    where = ".".join(str(x) for x in first.get("loc", []) if x != "body")
    return _error(422, "invalid_request", f"{where}: {first.get('msg', 'invalid request')}".strip(": "))


# ------------------------------------------------------------------ the boundaries
for boundary in (MerchantApi(), CheckoutPage(), StepUpPage(), OutcomePage(), LoginPage(), ReviewConsole(),
                 BankCallbackApi()):
    app.include_router(boundary.router)
for module in (internal_api, demo_shop, security_panel, dev_tools):
    app.include_router(module.router)


# ------------------------------------------------------------------ static pages and small utilities
@app.get("/verify")
def verify_page():
    return FileResponse(config.WEB / "verify.html")


@app.get("/api/config")
def ui_config():
    return {"vault_origin": config.VAULT_ORIGIN, "bank_app_url": config.BANK_APP_URL, "demo": config.DEMO_MODE}


@app.get("/health")
def health():
    return {"ok": True}


@app.get("/favicon.ico", include_in_schema=False)
def favicon():
    return RedirectResponse("/static/favicon.svg")
