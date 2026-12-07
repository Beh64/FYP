"""LoginPage: the staff sign-in screen with its two steps (web/login.html; Figure 14).

    GET  /login         the page
    POST /auth/login    email + password: "MFA required (pending session)"
    POST /auth/mfa      the 6-digit code: the session, set as an HttpOnly cookie, and the role's home page
    GET  /auth/me       who is signed in
    POST /auth/logout   end the session"""
from fastapi import APIRouter, Request, Response
from fastapi.responses import FileResponse
from pydantic import BaseModel

from api.controller.identity_access_controller import IdentityAccessController
from common import config, trace


class LoginIn(BaseModel):
    email: str
    password: str


class MfaIn(BaseModel):
    pending_session: str
    code: str


class LoginPage:
    def __init__(self):
        self.router = APIRouter()
        add = self.router.add_api_route
        add("/login", self.show, methods=["GET"])
        add("/auth/login", self.submit_credentials, methods=["POST"])
        add("/auth/mfa", self.submit_code, methods=["POST"])
        add("/auth/me", self.me, methods=["GET"])
        add("/auth/logout", self.sign_out, methods=["POST"])

    def show(self):
        return FileResponse(config.WEB / "login.html")

    def submit_credentials(self, body: LoginIn):
        """Enter email + password. Figure 14 step 1."""
        return IdentityAccessController.sign_in(body.email, body.password, trace.Arrows().add(14, 1))

    def submit_code(self, body: MfaIn, response: Response):
        """Enter the 6-digit code. Figure 14 step 10."""
        out = IdentityAccessController.verify_mfa(body.pending_session, body.code, trace.Arrows().add(14, 10))
        response.set_cookie(IdentityAccessController.COOKIE, out["session_id"], httponly=True, samesite="strict",
                            secure=config.COOKIE_SECURE, max_age=IdentityAccessController.ABSOLUTE_SECONDS, path="/")
        return {"email": out["email"], "role": out["role"], "home": out["home"]}

    def me(self, request: Request):
        return IdentityAccessController.current(request.cookies.get(IdentityAccessController.COOKIE))

    def sign_out(self, request: Request, response: Response):
        IdentityAccessController.sign_out(request.cookies.get(IdentityAccessController.COOKIE))
        response.delete_cookie(IdentityAccessController.COOKIE, path="/")
        return {"ok": True}
