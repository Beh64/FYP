"""Back-office sign-in (tech doc 6.4 Identity & Access, 6.9.3 and Figure 12).

Staff (fraud analysts) sign in in two steps, exactly as Figure 12 draws them:
  1. POST /auth/login   email + password. Checks the lockout, loads the user and Argon2id hash, verifies the
                        password (19 MiB, 2 iterations). A wrong password adds 1 to the failed count (lock after 5)
                        and gives a generic error. A correct one gives "MFA required (pending session)".
  2. POST /auth/mfa     the pending session and a 6-digit TOTP code (RFC 6238). On success: create session, audit
                        event login.success, HttpOnly cookie, and the role's home page.

The session id is random and only its SHA-256 hash is stored. A session ends after 15 minutes idle. A TOTP code
works once. Errors are generic, so an attacker cannot tell which part was wrong.

Not in this prototype yet: registration, passkeys (WebAuthn), recovery codes, password reset, other roles.
"""
from __future__ import annotations

import hashlib
import json
import secrets
import sqlite3
import time
from contextlib import closing
from typing import Callable

import pyotp
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from fastapi import APIRouter, Depends, Request, Response
from pydantic import BaseModel

from common import config
from common.crypto import b64, canonical, decrypt_envelope, encrypt_envelope, hmac_ok, hmac_sha256, unb64
from common.errors import fail

config.ensure_keys()   # this module is imported before api/app.py gets to create the keys
AUTH_KEY = config.secret("auth_key")
MFA_KEY = config.secret("mfa_key")
HASHER = PasswordHasher(time_cost=2, memory_cost=19456, parallelism=1)   # Argon2id
DUMMY_HASH = HASHER.hash("not-a-real-password")   # checked for unknown emails so timing does not reveal them

COOKIE = "spg_session"
IDLE_SECONDS = 15 * 60
ABSOLUTE_SECONDS = 8 * 3600
LOCK_AFTER = 5
LOCK_SECONDS = 15 * 60
PENDING_SECONDS = 5 * 60
TOTP_STEP = 30
ROLE_HOME = {"ANALYST": "/backoffice"}


def _wrap_totp(email: str, secret: str) -> str:
    env = encrypt_envelope(MFA_KEY, secret.encode(), aad=email.encode())
    return json.dumps({k: b64(v) for k, v in env.items()})


def _unwrap_totp(email: str, stored: str) -> str:
    e = {k: unb64(v) for k, v in json.loads(stored).items()}
    return decrypt_envelope(MFA_KEY, e["ciphertext"], e["nonce"], e["wrapped_dek"], email.encode()).decode()


def match_totp(secret: str, code: str, last_step: int) -> int | None:
    """The time step the code belongs to (one step of clock drift allowed), or None.

    A step at or before `last_step` is refused, so a code that was already used cannot be used again."""
    code = (code or "").strip()
    if not (code.isascii() and code.isdigit() and len(code) == 6):
        return None
    now_step = int(time.time()) // TOTP_STEP
    totp = pyotp.TOTP(secret)
    for step in (now_step - 1, now_step, now_step + 1):
        if secrets.compare_digest(totp.at(step * TOTP_STEP), code) and step > last_step:
            return step
    return None


def dev_authenticator() -> dict:
    """What a staff member's phone would show. Demo mode only: stands in for the authenticator app."""
    secret = config.staff_secret("analyst_totp")
    uri = pyotp.TOTP(secret).provisioning_uri(name=config.DEMO_ANALYST_EMAIL, issuer_name="SPG prototype")
    now = int(time.time())
    return {"email": config.DEMO_ANALYST_EMAIL, "code": pyotp.TOTP(secret).now(),
            "seconds_left": TOTP_STEP - now % TOTP_STEP, "otpauth_uri": uri}


class LoginIn(BaseModel):
    email: str
    password: str


class MfaIn(BaseModel):
    pending_session: str
    code: str


def setup(db: Callable[[], sqlite3.Connection], audit: Callable) -> tuple[APIRouter, Callable, Callable]:
    """Create the tables, seed the demo analyst; return (router, require_analyst, current_staff).

    `require_analyst` is a FastAPI dependency (401 if signed out, 403 if the wrong role). `current_staff`
    does the same session check without the role test, for page routes that redirect instead of answering 401."""
    with closing(db()) as c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS staff_user (
            email TEXT PRIMARY KEY, role TEXT, password_hash TEXT, totp_secret TEXT, last_totp_step INTEGER);
        CREATE TABLE IF NOT EXISTS staff_session (
            id_hash TEXT PRIMARY KEY, email TEXT, role TEXT, created_at REAL, last_seen REAL);
        CREATE TABLE IF NOT EXISTS login_attempt (email TEXT PRIMARY KEY, failed INTEGER, locked_until REAL);
        """)
        if not c.execute("SELECT 1 FROM staff_user").fetchone():
            email = config.DEMO_ANALYST_EMAIL
            c.execute("INSERT INTO staff_user VALUES (?,?,?,?,0)",
                      (email, "ANALYST", HASHER.hash(config.staff_secret("analyst_password")),
                       _wrap_totp(email, config.staff_secret("analyst_totp"))))
        c.commit()

    router = APIRouter()

    def locked(c: sqlite3.Connection, email: str) -> bool:
        row = c.execute("SELECT locked_until FROM login_attempt WHERE email=?", (email,)).fetchone()
        return bool(row and row["locked_until"] > time.time())

    def failed(email: str, step: str) -> None:
        """failed count + 1 (lock after 5): also for unknown emails; audit login.failed; generic error."""
        with closing(db()) as c, c:
            row = c.execute("SELECT failed FROM login_attempt WHERE email=?", (email,)).fetchone()
            n = (row["failed"] if row else 0) + 1
            until = time.time() + LOCK_SECONDS if n >= LOCK_AFTER else 0
            c.execute("INSERT INTO login_attempt VALUES (?,?,?) ON CONFLICT(email) DO UPDATE SET failed=?, locked_until=?",
                      (email, 0 if until else n, until, 0 if until else n, until))
            audit(c, f"staff:{email[:60]}", "login.failed", {"step": step, "locked": bool(until)})
        fail(401, "invalid_credentials", "Invalid email, password or code")

    def sign_pending(email: str) -> str:
        body = b64(canonical({"u": email, "exp": int(time.time()) + PENDING_SECONDS, "n": secrets.token_hex(8)}))
        return body + "." + hmac_sha256(AUTH_KEY, body.encode())

    def read_pending(token: str) -> str:
        try:
            body, sig = token.split(".")
            data = json.loads(unb64(body))
        except (ValueError, json.JSONDecodeError):
            fail(401, "sign_in_expired", "Sign-in expired. Start again.")
        if not hmac_ok(AUTH_KEY, body.encode(), sig) or data["exp"] < time.time():
            fail(401, "sign_in_expired", "Sign-in expired. Start again.")
        return data["u"]

    @router.post("/auth/login")
    def login(body: LoginIn):
        email = body.email.strip().lower()[:80]
        with closing(db()) as c:
            if locked(c, email):                                                    # check rate limit / lockout
                fail(429, "locked", "Too many failed attempts. Sign-in is paused for 15 minutes.")
            user = c.execute("SELECT * FROM staff_user WHERE email=?", (email,)).fetchone()   # load user + hash
        try:
            HASHER.verify(user["password_hash"] if user else DUMMY_HASH, body.password)      # verify password
            ok = user is not None
        except (VerificationError, InvalidHashError):
            ok = False
        if not ok:
            failed(email, "password")
        return {"mfa_required": True, "pending_session": sign_pending(email)}

    @router.post("/auth/mfa")
    def mfa(body: MfaIn, response: Response):
        email = read_pending(body.pending_session)
        with closing(db()) as c:
            if locked(c, email):
                fail(429, "locked", "Too many failed attempts. Sign-in is paused for 15 minutes.")
            user = c.execute("SELECT * FROM staff_user WHERE email=?", (email,)).fetchone()
        step = match_totp(_unwrap_totp(email, user["totp_secret"]), body.code, user["last_totp_step"]) if user else None
        if step is None:
            failed(email, "totp")
        sid = secrets.token_urlsafe(32)
        now = time.time()
        with closing(db()) as c, c:
            c.execute("UPDATE staff_user SET last_totp_step=? WHERE email=?", (step, email))
            c.execute("DELETE FROM login_attempt WHERE email=?", (email,))
            c.execute("INSERT INTO staff_session VALUES (?,?,?,?,?)",
                      (hashlib.sha256(sid.encode()).hexdigest(), email, user["role"], now, now))      # create session
            audit(c, f"staff:{email}", "login.success", {"role": user["role"], "mfa": "totp"})
        response.set_cookie(COOKIE, sid, httponly=True, samesite="strict", secure=config.COOKIE_SECURE,
                            max_age=ABSOLUTE_SECONDS, path="/")
        return {"email": email, "role": user["role"], "home": ROLE_HOME[user["role"]]}

    def current(request: Request) -> dict:
        sid = request.cookies.get(COOKIE)
        if not sid:
            fail(401, "sign_in_required", "Sign in required")
        key = hashlib.sha256(sid.encode()).hexdigest()
        now = time.time()
        with closing(db()) as c, c:
            s = c.execute("SELECT * FROM staff_session WHERE id_hash=?", (key,)).fetchone()
            if not s or now - s["last_seen"] > IDLE_SECONDS or now - s["created_at"] > ABSOLUTE_SECONDS:
                if s:
                    c.execute("DELETE FROM staff_session WHERE id_hash=?", (key,))
                fail(401, "session_ended", "Session ended. Sign in again.")
            c.execute("UPDATE staff_session SET last_seen=? WHERE id_hash=?", (now, key))
        return {"email": s["email"], "role": s["role"]}

    def require_analyst(request: Request) -> dict:
        """check role ANALYST + MFA session (Figure 13 step 7). A session exists only after the MFA step."""
        s = current(request)
        if s["role"] != "ANALYST":
            fail(403, "forbidden", "This action needs the fraud analyst role")
        return s

    @router.get("/auth/me")
    def me(staff: dict = Depends(current)):
        return staff

    @router.post("/auth/logout")
    def logout(request: Request, response: Response):
        sid = request.cookies.get(COOKIE)
        if sid:
            h = hashlib.sha256(sid.encode()).hexdigest()
            with closing(db()) as c, c:
                s = c.execute("SELECT email FROM staff_session WHERE id_hash=?", (h,)).fetchone()
                c.execute("DELETE FROM staff_session WHERE id_hash=?", (h,))
                if s:
                    audit(c, f"staff:{s['email']}", "logout", {})
        response.delete_cookie(COOKIE, path="/")
        return {"ok": True}

    return router, require_analyst, current
