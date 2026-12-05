"""Back-office sign-in (tech doc 6.4 Identity & Access, 6.11, 6.9.3, 6.9.4).

Staff (fraud analysts) sign in in two steps:
  1. password, checked against an Argon2id hash (19 MiB memory, 2 iterations)
  2. a 6-digit TOTP code (RFC 6238) from an authenticator app

Only after both does the server create a session. The session id is random, only its SHA-256 hash is stored,
and it reaches the browser in an HttpOnly, SameSite=Strict cookie. A session ends after 15 minutes idle.
Five failed attempts lock the username for 15 minutes. Errors are generic, so an attacker cannot tell which
part was wrong. Every sign-in, failure and sign-out goes into the audit log.

Not in this prototype yet: registration, passkeys, recovery codes, password reset, other roles.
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
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel

from common import config
from common.crypto import b64, canonical, decrypt_envelope, encrypt_envelope, hmac_ok, hmac_sha256, unb64

config.ensure_keys()   # this module is imported before api/app.py gets to create the keys
AUTH_KEY = config.secret("auth_key")
MFA_KEY = config.secret("mfa_key")
HASHER = PasswordHasher(time_cost=2, memory_cost=19456, parallelism=1)   # Argon2id
DUMMY_HASH = HASHER.hash("not-a-real-password")   # checked for unknown usernames so timing does not reveal them

COOKIE = "spg_session"
IDLE_SECONDS = 15 * 60
ABSOLUTE_SECONDS = 8 * 3600
LOCK_AFTER = 5
LOCK_SECONDS = 15 * 60
CHALLENGE_SECONDS = 5 * 60
TOTP_STEP = 30


def _wrap_totp(username: str, secret: str) -> str:
    env = encrypt_envelope(MFA_KEY, secret.encode(), aad=username.encode())
    return json.dumps({k: b64(v) for k, v in env.items()})


def _unwrap_totp(username: str, stored: str) -> str:
    e = {k: unb64(v) for k, v in json.loads(stored).items()}
    return decrypt_envelope(MFA_KEY, e["ciphertext"], e["nonce"], e["wrapped_dek"], username.encode()).decode()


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
    uri = pyotp.TOTP(secret).provisioning_uri(name=config.DEMO_ANALYST_USER, issuer_name="SPG prototype")
    now = int(time.time())
    return {"username": config.DEMO_ANALYST_USER, "code": pyotp.TOTP(secret).now(),
            "seconds_left": TOTP_STEP - now % TOTP_STEP, "otpauth_uri": uri}


class LoginIn(BaseModel):
    username: str
    password: str


class MfaIn(BaseModel):
    challenge: str
    code: str


def setup(db: Callable[[], sqlite3.Connection], audit: Callable) -> tuple[APIRouter, Callable, Callable]:
    """Create the tables, seed the demo analyst; return (router, require_analyst, current_staff).

    `require_analyst` is a FastAPI dependency (401 if signed out, 403 if the wrong role). `current_staff`
    does the same session check without the role test, for page routes that redirect instead of answering 401."""
    with closing(db()) as c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS staff_user (
            username TEXT PRIMARY KEY, role TEXT, password_hash TEXT, totp_secret TEXT, last_totp_step INTEGER);
        CREATE TABLE IF NOT EXISTS staff_session (
            id_hash TEXT PRIMARY KEY, username TEXT, role TEXT, created_at REAL, last_seen REAL);
        CREATE TABLE IF NOT EXISTS login_attempt (username TEXT PRIMARY KEY, failed INTEGER, locked_until REAL);
        """)
        if not c.execute("SELECT 1 FROM staff_user").fetchone():
            user = config.DEMO_ANALYST_USER
            c.execute("INSERT INTO staff_user VALUES (?,?,?,?,0)",
                      (user, "ANALYST", HASHER.hash(config.staff_secret("analyst_password")),
                       _wrap_totp(user, config.staff_secret("analyst_totp"))))
        c.commit()

    router = APIRouter()

    def locked(c: sqlite3.Connection, username: str) -> bool:
        row = c.execute("SELECT locked_until FROM login_attempt WHERE username=?", (username,)).fetchone()
        return bool(row and row["locked_until"] > time.time())

    def fail(username: str, why: str) -> None:
        """Count a failure (also for unknown usernames), lock after five, write the audit entry, answer 401."""
        with closing(db()) as c, c:
            row = c.execute("SELECT failed FROM login_attempt WHERE username=?", (username,)).fetchone()
            n = (row["failed"] if row else 0) + 1
            until = time.time() + LOCK_SECONDS if n >= LOCK_AFTER else 0
            c.execute("INSERT INTO login_attempt VALUES (?,?,?) ON CONFLICT(username) DO UPDATE SET failed=?, locked_until=?",
                      (username, 0 if until else n, until, 0 if until else n, until))
            audit(c, f"staff:{username[:40]}", "auth.login_failed", {"step": why, "locked": bool(until)})
        raise HTTPException(401, "Invalid username, password or code")

    def sign_challenge(username: str) -> str:
        body = b64(canonical({"u": username, "exp": int(time.time()) + CHALLENGE_SECONDS, "n": secrets.token_hex(8)}))
        return body + "." + hmac_sha256(AUTH_KEY, body.encode())

    def read_challenge(token: str) -> str:
        try:
            body, sig = token.split(".")
            data = json.loads(unb64(body))
        except (ValueError, json.JSONDecodeError):
            raise HTTPException(401, "Sign-in expired. Start again.")
        if not hmac_ok(AUTH_KEY, body.encode(), sig) or data["exp"] < time.time():
            raise HTTPException(401, "Sign-in expired. Start again.")
        return data["u"]

    @router.post("/v1/auth/login")
    def login(body: LoginIn):
        username = body.username.strip().lower()[:64]
        with closing(db()) as c:
            if locked(c, username):
                raise HTTPException(429, "Too many failed attempts. Sign-in is paused for 15 minutes.")
            user = c.execute("SELECT * FROM staff_user WHERE username=?", (username,)).fetchone()
        try:
            HASHER.verify(user["password_hash"] if user else DUMMY_HASH, body.password)
            ok = user is not None
        except (VerificationError, InvalidHashError):
            ok = False
        if not ok:
            fail(username, "password")
        return {"mfa_required": True, "challenge": sign_challenge(username)}

    @router.post("/v1/auth/mfa")
    def mfa(body: MfaIn, response: Response):
        username = read_challenge(body.challenge)
        with closing(db()) as c:
            if locked(c, username):
                raise HTTPException(429, "Too many failed attempts. Sign-in is paused for 15 minutes.")
            user = c.execute("SELECT * FROM staff_user WHERE username=?", (username,)).fetchone()
        step = match_totp(_unwrap_totp(username, user["totp_secret"]), body.code, user["last_totp_step"]) if user else None
        if step is None:
            fail(username, "totp")
        sid = secrets.token_urlsafe(32)
        now = time.time()
        with closing(db()) as c, c:
            c.execute("UPDATE staff_user SET last_totp_step=? WHERE username=?", (step, username))
            c.execute("DELETE FROM login_attempt WHERE username=?", (username,))
            c.execute("INSERT INTO staff_session VALUES (?,?,?,?,?)",
                      (hashlib.sha256(sid.encode()).hexdigest(), username, user["role"], now, now))
            audit(c, f"staff:{username}", "auth.login", {"role": user["role"], "mfa": "totp"})
        response.set_cookie(COOKIE, sid, httponly=True, samesite="strict", secure=config.COOKIE_SECURE,
                            max_age=ABSOLUTE_SECONDS, path="/")
        return {"username": username, "role": user["role"]}

    def current(request: Request) -> dict:
        sid = request.cookies.get(COOKIE)
        if not sid:
            raise HTTPException(401, "Sign in required")
        key = hashlib.sha256(sid.encode()).hexdigest()
        now = time.time()
        with closing(db()) as c, c:
            s = c.execute("SELECT * FROM staff_session WHERE id_hash=?", (key,)).fetchone()
            if not s or now - s["last_seen"] > IDLE_SECONDS or now - s["created_at"] > ABSOLUTE_SECONDS:
                if s:
                    c.execute("DELETE FROM staff_session WHERE id_hash=?", (key,))
                raise HTTPException(401, "Session ended. Sign in again.")
            c.execute("UPDATE staff_session SET last_seen=? WHERE id_hash=?", (now, key))
        return {"username": s["username"], "role": s["role"]}

    def require_analyst(request: Request) -> dict:
        s = current(request)
        if s["role"] != "ANALYST":
            raise HTTPException(403, "This action needs the fraud analyst role")
        return s

    @router.get("/api/auth/me")
    def me(staff: dict = Depends(current)):
        return staff

    @router.post("/v1/auth/logout")
    def logout(request: Request, response: Response):
        sid = request.cookies.get(COOKIE)
        if sid:
            with closing(db()) as c, c:
                s = c.execute("SELECT username FROM staff_session WHERE id_hash=?",
                              (hashlib.sha256(sid.encode()).hexdigest(),)).fetchone()
                c.execute("DELETE FROM staff_session WHERE id_hash=?", (hashlib.sha256(sid.encode()).hexdigest(),))
                if s:
                    audit(c, f"staff:{s['username']}", "auth.logout", {})
        response.delete_cookie(COOKIE, path="/")
        return {"ok": True}

    return router, require_analyst, current
