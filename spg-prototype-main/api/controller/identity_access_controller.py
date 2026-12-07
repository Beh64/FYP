"""IdentityAccessController: staff sign-in, MFA, sessions and role checks (tech doc 6.4 Identity & Access, 6.9.3,
Figures 14 and 15).

Staff (fraud analysts) sign in in two steps, as Figure 14 draws them:
  1. sign_in(email, password)     checks the lockout, loads the user and Argon2id hash, verifies the password (19 MiB,
                                  2 iterations). A wrong password adds 1 to the failed count (lock after 5) and gives a
                                  generic error. A correct one gives "MFA required (pending session)".
  2. verify_mfa(pending, code)    checks the 6-digit TOTP code (RFC 6238, a code works once), creates the session and
                                  audits login.success. The caller sets the HttpOnly cookie.

The session id is random and only its SHA-256 hash is stored. A session ends after 15 minutes idle. Errors are generic,
so an attacker cannot tell which part was wrong.

Not in this prototype yet: registration, passkeys (WebAuthn), recovery codes, password reset, other roles.
"""
from __future__ import annotations

import json
import secrets
import time
from contextlib import closing
from functools import lru_cache

import pyotp
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError

from common import config, schema, trace
from common.crypto import b64, decrypt_envelope, encrypt_envelope, unb64
from common.entity.audit_event import AuditEvent
from common.entity.session import ABSOLUTE_SECONDS, COOKIE, Session
from common.entity.user import User
from common.errors import fail

db = schema.connect
HASHER = PasswordHasher(time_cost=2, memory_cost=19456, parallelism=1)   # Argon2id
TOTP_STEP = 30
ROLE_HOME = {"ANALYST": "/backoffice"}


@lru_cache
def _dummy_hash() -> str:
    return HASHER.hash("not-a-real-password")   # checked for unknown emails so timing does not reveal them


@lru_cache
def _mfa_key() -> bytes:
    return config.secret("mfa_key")


def _wrap_totp(email: str, secret: str) -> str:
    env = encrypt_envelope(_mfa_key(), secret.encode(), aad=email.encode())
    return json.dumps({k: b64(v) for k, v in env.items()})


def _unwrap_totp(email: str, stored: str) -> str:
    e = {k: unb64(v) for k, v in json.loads(stored).items()}
    return decrypt_envelope(_mfa_key(), e["ciphertext"], e["nonce"], e["wrapped_dek"], email.encode()).decode()


class IdentityAccessController:
    COOKIE = COOKIE
    ABSOLUTE_SECONDS = ABSOLUTE_SECONDS

    @staticmethod
    def setup() -> None:
        """Create the staff tables and seed the demo analyst (random password and TOTP secret, made once per install)."""
        with closing(db()) as c:
            User.ensure_tables(c)
            Session.ensure_table(c)
            if not User.exists_any(c):
                email = config.DEMO_ANALYST_EMAIL
                User.seed(c, email, "ANALYST", HASHER.hash(config.staff_secret("analyst_password")),
                          _wrap_totp(email, config.staff_secret("analyst_totp")))
            c.commit()

    # ------------------------------------------------------------------ step 1: email + password (Figure 14 steps 2 to 9)
    @staticmethod
    def sign_in(email: str, password: str, arrows: trace.Arrows) -> dict:
        """sign_in(email, password): {"mfa_required": True, "pending_session": ...}, or a generic 401 (429 when locked).
        `arrows` carries Figure 14 step 1 from the LoginPage; they are written once the account is known to exist."""
        email = email.strip().lower()[:80]
        arrows.add(14, 2)
        with closing(db()) as c:
            IdentityAccessController.check_lockout(c, email, arrows)
            user = User.load(c, email, arrows)
        ok = IdentityAccessController.verify_password(user, password, arrows)
        if not ok:
            arrows.add(14, 7)                                      # generic error (wrong password)
            IdentityAccessController._failed(email, "password", user, arrows)
        pending = Session.create_pending(email, arrows)
        arrows.add(14, 9)
        with closing(db()) as c, c:
            arrows.flush(c, f"login:{email}")
        return {"mfa_required": True, "pending_session": pending}

    @staticmethod
    def check_lockout(c, email: str, arrows: trace.Arrows | None = None) -> None:
        """check_lockout(email): 5 failures lock the email for 15 minutes (429). Figure 14 step 3."""
        if arrows is not None:
            arrows.add(14, 3)
        User.require_unlocked(c, email)

    @staticmethod
    def verify_password(user: dict | None, password: str, arrows: trace.Arrows | None = None) -> bool:
        """verify_password(hash): Argon2id. An unknown email is checked against a dummy hash so timing is the same."""
        if arrows is not None:
            arrows.add(14, 5)
        try:
            HASHER.verify(user["password_hash"] if user else _dummy_hash(), password)
            return user is not None
        except (VerificationError, InvalidHashError):
            return False

    @staticmethod
    def _failed(email: str, step: str, user: dict | None, arrows: trace.Arrows) -> None:
        """failed count + 1 (lock after 5): also for unknown emails; audit login.failed; generic error."""
        with closing(db()) as c, c:
            locked = User.record_failure(c, email, arrows)
            AuditEvent.append(c, f"staff:{email[:60]}", "login.failed", {"step": step, "locked": locked})
            if user:
                arrows.flush(c, f"login:{email}")
        fail(401, "invalid_credentials", "Invalid email, password or code")

    # ------------------------------------------------------------------ step 2: the TOTP code (Figure 14 steps 11 to 15)
    @staticmethod
    def verify_mfa(pending_session: str, code: str, arrows: trace.Arrows) -> dict:
        """verify_mfa(pending session, code): create the session. Returns {email, role, home, session_id}; the caller
        puts session_id in an HttpOnly cookie."""
        arrows.add(14, 11)
        email = Session.read_pending(pending_session)
        with closing(db()) as c:
            User.require_unlocked(c, email)
            user = User.load(c, email)
        step = IdentityAccessController.verify_totp(_unwrap_totp(email, user["totp_secret"]) if user else None, code,
                                                    user["last_totp_step"] if user else 0, arrows) if user else None
        if step is None:
            IdentityAccessController._failed(email, "totp", user, arrows)
        with closing(db()) as c, c:
            User.use_totp_step(c, email, step)
            User.clear_failures(c, email)
            sid = Session.activate(c, user, arrows)
            AuditEvent.append(c, f"staff:{email}", "login.success", {"role": user["role"], "mfa": "totp"},
                              arrow=(14, 14), subject=f"login:{email}")
            arrows.add(14, 15)
            arrows.flush(c, f"login:{email}")
        return {"email": email, "role": user["role"], "home": ROLE_HOME[user["role"]], "session_id": sid}

    @staticmethod
    def verify_totp(secret: str | None, code: str, last_step: int, arrows: trace.Arrows | None = None) -> int | None:
        """verify_totp(code): the time step the code belongs to (one step of clock drift allowed), or None.
        A step at or before `last_step` is refused, so a code that was already used cannot be used again.
        Figure 14 step 12."""
        if arrows is not None:
            arrows.add(14, 12)
        code = (code or "").strip()
        if secret is None or not (code.isascii() and code.isdigit() and len(code) == 6):
            return None
        now_step = int(time.time()) // TOTP_STEP
        totp = pyotp.TOTP(secret)
        for step in (now_step - 1, now_step, now_step + 1):
            if secrets.compare_digest(totp.at(step * TOTP_STEP), code) and step > last_step:
                return step
        return None

    # ------------------------------------------------------------------ signed-in sessions
    @staticmethod
    def current(sid: str | None) -> dict:
        """The signed-in {email, role}; 401 if signed out or the session ended."""
        with closing(db()) as c, c:
            return Session.current(c, sid)

    @staticmethod
    def require_analyst(sid: str | None, arrows: trace.Arrows | None = None, arrow: tuple[int, int] = (15, 2)) -> dict:
        """require_analyst(session): the ANALYST role and an MFA-backed session (a session exists only after the MFA
        step). 401 if signed out, 403 for another role. Figure 15 steps 2 and 10."""
        s = IdentityAccessController.current(sid)
        if arrows is not None:
            arrows.add(*arrow)
        if s["role"] != "ANALYST":
            fail(403, "forbidden", "This action needs the fraud analyst role")
        return s

    @staticmethod
    def sign_out(sid: str | None) -> None:
        if sid:
            with closing(db()) as c, c:
                email = Session.end(c, sid)
                if email:
                    AuditEvent.append(c, f"staff:{email}", "logout", {})

    @staticmethod
    def dev_authenticator() -> dict:
        """What a staff member's phone would show. Demo mode only: stands in for the authenticator app."""
        secret = config.staff_secret("analyst_totp")
        uri = pyotp.TOTP(secret).provisioning_uri(name=config.DEMO_ANALYST_EMAIL, issuer_name="SPG prototype")
        now = int(time.time())
        return {"email": config.DEMO_ANALYST_EMAIL, "code": pyotp.TOTP(secret).now(),
                "seconds_left": TOTP_STEP - now % TOTP_STEP, "otpauth_uri": uri}
