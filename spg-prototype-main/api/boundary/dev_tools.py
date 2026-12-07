"""Development stand-ins: the virtual authenticator app and the dev inbox (web/authenticator.html, web/inbox.html).
Demo mode only. Not in the sequence diagrams.

    GET /dev/authenticator, /api/dev/authenticator   the analyst's current 6-digit code, as a phone app would show it
    GET /dev/inbox, /api/dev/inbox                    the emails the system sent (the TD's mail catcher, Mailpit)

A module of functions with a router (no class)."""
import segno
from fastapi import APIRouter
from fastapi.responses import FileResponse

from api.boundary.demo_guard import DEMO
from api.controller import demo_controller
from api.controller.identity_access_controller import IdentityAccessController
from common import config

router = APIRouter()


@router.get("/api/dev/authenticator", **DEMO)
def authenticator_data():
    """Demo mode only: shows the analyst's current TOTP code, standing in for the phone's authenticator app."""
    d = IdentityAccessController.dev_authenticator()
    d["qr_image"] = segno.make(d["otpauth_uri"], error="m").svg_data_uri(scale=4)
    return d


@router.get("/api/dev/inbox", **DEMO)
def dev_inbox():
    """Demo mode only: the emails the system sent."""
    return demo_controller.dev_inbox()


@router.get("/dev/authenticator", **DEMO)
def authenticator_page():
    return FileResponse(config.WEB / "authenticator.html")


@router.get("/dev/inbox", **DEMO)
def inbox_page():
    return FileResponse(config.WEB / "inbox.html")
