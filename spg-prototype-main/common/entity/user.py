"""USER: a staff account: its Argon2id password hash, its encrypted TOTP secret and its failed-sign-in counter
(tech doc 6.10, 6.9.3). The password and TOTP checks themselves are IdentityAccessController's job; this class stores
the account and keeps the lockout rule (5 failures lock the email for 15 minutes)."""
from __future__ import annotations

import sqlite3
import time

from common import trace
from common.errors import fail

LOCK_AFTER = 5
LOCK_SECONDS = 15 * 60


class User:
    LOCK_AFTER = LOCK_AFTER
    LOCK_SECONDS = LOCK_SECONDS

    @staticmethod
    def ensure_tables(c: sqlite3.Connection) -> None:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS staff_user (
            email TEXT PRIMARY KEY, role TEXT, password_hash TEXT, totp_secret TEXT, last_totp_step INTEGER);
        CREATE TABLE IF NOT EXISTS login_attempt (email TEXT PRIMARY KEY, failed INTEGER, locked_until REAL);
        """)

    @staticmethod
    def exists_any(c: sqlite3.Connection) -> bool:
        return bool(c.execute("SELECT 1 FROM staff_user").fetchone())

    @staticmethod
    def seed(c: sqlite3.Connection, email: str, role: str, password_hash: str, totp_secret: str) -> None:
        c.execute("INSERT INTO staff_user VALUES (?,?,?,?,0)", (email, role, password_hash, totp_secret))

    @staticmethod
    def load(c: sqlite3.Connection, email: str, arrows: trace.Arrows | None = None) -> dict | None:
        """The account with this email (and its Argon2id hash), or None. Figure 14 step 4."""
        row = c.execute("SELECT * FROM staff_user WHERE email=?", (email,)).fetchone()
        if row and arrows is not None:
            arrows.add(14, 4)
        return dict(row) if row else None

    @staticmethod
    def is_locked(c: sqlite3.Connection, email: str) -> bool:
        row = c.execute("SELECT locked_until FROM login_attempt WHERE email=?", (email,)).fetchone()
        return bool(row and row["locked_until"] > time.time())

    @staticmethod
    def record_failure(c: sqlite3.Connection, email: str, arrows: trace.Arrows | None = None) -> bool:
        """failed count + 1, lock after 5 (also for an email that has no account, so the answer does not reveal it).
        Returns True when this failure locked the email. Figure 14 step 6."""
        row = c.execute("SELECT failed FROM login_attempt WHERE email=?", (email,)).fetchone()
        n = (row["failed"] if row else 0) + 1
        until = time.time() + LOCK_SECONDS if n >= LOCK_AFTER else 0
        c.execute("INSERT INTO login_attempt VALUES (?,?,?) ON CONFLICT(email) DO UPDATE SET failed=?, locked_until=?",
                  (email, 0 if until else n, until, 0 if until else n, until))
        if arrows is not None:
            arrows.add(14, 6)
        return bool(until)

    @staticmethod
    def clear_failures(c: sqlite3.Connection, email: str) -> None:
        c.execute("DELETE FROM login_attempt WHERE email=?", (email,))

    @staticmethod
    def use_totp_step(c: sqlite3.Connection, email: str, step: int) -> None:
        """Remember the newest TOTP step used, so the same code cannot be used twice."""
        c.execute("UPDATE staff_user SET last_totp_step=? WHERE email=?", (step, email))

    @staticmethod
    def require_unlocked(c: sqlite3.Connection, email: str) -> None:
        if User.is_locked(c, email):
            fail(429, "locked", "Too many failed attempts. Sign-in is paused for 15 minutes.")
