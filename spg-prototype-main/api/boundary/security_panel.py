"""The security panel: shows what is stored and lets the demo play an attacker (web/security.html). Demo mode only
(SPG_DEMO_MODE=0 turns every route here into a 404). Not in the sequence diagrams.

    GET  /security                          the page
    GET  /api/security                      payments with their checksum state, the audit chain, webhooks, vault and acquirer rows
    POST /api/demo/tamper/payment/{id}      edit a payment's amount directly in the database
    POST /api/demo/tamper/audit             edit the first audit entry directly in the database
    POST /api/demo/reset                    empty the demo data in every service

A module of functions with a router (no class)."""
from fastapi import APIRouter
from fastapi.responses import FileResponse

from api.boundary import demo_shop
from api.boundary.demo_guard import DEMO
from api.controller import demo_controller
from common import config

router = APIRouter()


@router.get("/security", **DEMO)
def security_page():
    return FileResponse(config.WEB / "security.html")


@router.get("/api/security", **DEMO)
def security_overview():
    return demo_controller.security_overview()


@router.post("/api/demo/tamper/payment/{pid}", **DEMO)
def tamper_payment(pid: str):
    """Simulates an attacker editing the database directly (bypassing the app)."""
    return demo_controller.tamper_payment(pid)


@router.post("/api/demo/tamper/audit", **DEMO)
def tamper_audit():
    return demo_controller.tamper_audit()


@router.post("/api/demo/reset", **DEMO)
def reset_demo():
    out = demo_controller.reset()
    demo_shop.MERCHANT_INBOX.clear()
    return out
