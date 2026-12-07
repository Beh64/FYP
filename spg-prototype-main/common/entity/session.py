"""SESSION: a signed-in device, or a half-finished sign-in waiting for the MFA code (tech doc 6.10, 6.9.3).

  pending   a signed token (HMAC, 5 minutes) that proves the password step passed; nothing is stored
  active    a row holding only the SHA-256 of a random session id; 15 minutes idle or 8 hours in all ends it
"""
from __future__ import annotations

import hashlib
import json
import secrets
import sqlite3
import time
from functools import lru_cache

from common import config, trace
from common.crypto import b64, canonical, hmac_ok, hmac_sha256, unb64
from common.errors import fail

COOKIE = "spg_session"
IDLE_SECONDS = 15 * 60
ABSOLUTE_SECONDS = 8 * 3600
PENDING_SECONDS = 5 * 60


@lru_cache
def _auth_key() -> bytes:
    return config.secret("auth_key")


class Session:
    COOKIE = COOKIE
    ABSOLUTE_SECONDS = ABSOLUTE_SECONDS

    @staticmethod
    def ensure_table(c: sqlite3.Connection) -> None:
        c.execute("CREATE TABLE IF NOT EXISTS staff_session ("
                  "id_hash TEXT PRIMARY KEY, email TEXT, role TEXT, created_at REAL, last_seen REAL)")

    @staticmethod
    def create_pending(email: str, arrows: trace.Arrows | None = None) -> str:
        """MFA required: a signed 'pending session' token for this email. Figure 14 step 8."""
        body = b64(canonical({"u": email, "exp": int(time.time()) + PENDING_SECONDS, "n": secrets.token_hex(8)}))
        if arrows is not None:
            arrows.add(14, 8)
        return body + "." + hmac_sha256(_auth_key(), body.encode())

    @staticmethod
    def read_pending(token: str) -> str:
        """The email a pending-session token was issued for; a forged or expired token is refused."""
        try:
            body, sig = token.split(".")
            data = json.loads(unb64(body))
        except (ValueError, json.JSONDecodeError):
            fail(401, "sign_in_expired", "Sign-in expired. Start again.")
        if not hmac_ok(_auth_key(), body.encode(), sig) or data["exp"] < time.time():
            fail(401, "sign_in_expired", "Sign-in expired. Start again.")
        return data["u"]

    @staticmethod
    def activate(c: sqlite3.Connection, user: dict, arrows: trace.Arrows | None = None) -> str:
        """Create the signed-in session; returns the random session id for the cookie. Figure 14 step 13."""
        sid = secrets.token_urlsafe(32)
        now = time.time()
        c.execute("INSERT INTO staff_session VALUES (?,?,?,?,?)",
                  (hashlib.sha256(sid.encode()).hexdigest(), user["email"], user["role"], now, now))
        if arrows is not None:
            arrows.add(14, 13)
        return sid

    @staticmethod
    def current(c: sqlite3.Connection, sid: str | None) -> dict:
        """The signed-in {email, role} for this session id, refreshing its idle clock. Refuses a missing, unknown,
        idle or too old session."""
        if not sid:
            fail(401, "sign_in_required", "Sign in required")
        key = hashlib.sha256(sid.encode()).hexdigest()
        now = time.time()
        s = c.execute("SELECT * FROM staff_session WHERE id_hash=?", (key,)).fetchone()
        if not s or now - s["last_seen"] > IDLE_SECONDS or now - s["created_at"] > ABSOLUTE_SECONDS:
            if s:
                c.execute("DELETE FROM staff_session WHERE id_hash=?", (key,))
            fail(401, "session_ended", "Session ended. Sign in again.")
        c.execute("UPDATE staff_session SET last_seen=? WHERE id_hash=?", (now, key))
        return {"email": s["email"], "role": s["role"]}

    @staticmethod
    def end(c: sqlite3.Connection, sid: str) -> str | None:
        """Sign out: delete the session; returns the email it belonged to (or None)."""
        h = hashlib.sha256(sid.encode()).hexdigest()
        s = c.execute("SELECT email FROM staff_session WHERE id_hash=?", (h,)).fetchone()
        c.execute("DELETE FROM staff_session WHERE id_hash=?", (h,))
        return s["email"] if s else None
