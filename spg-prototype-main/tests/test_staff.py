"""Back-office sign-in (Figure 14: password, then TOTP), sessions, lockout, demo-only routes and browser headers."""
import time
from contextlib import closing

import pyotp
import pytest
from fastapi.testclient import TestClient

from api import app as spg
from common import config, schema
from common.crypto import b64, canonical
from common.entity.audit_event import AuditEvent

EMAIL = config.DEMO_ANALYST_EMAIL


def browser() -> TestClient:
    """A new browser with no cookies. Also forgets earlier code use and failures so tests do not affect each other."""
    with closing(schema.connect()) as c, c:
        c.execute("UPDATE staff_user SET last_totp_step=0")
        c.execute("DELETE FROM login_attempt")
        c.execute("DELETE FROM staff_session")
    return TestClient(spg.app)


def code() -> str:
    return pyotp.TOTP(config.staff_secret("analyst_totp")).now()


def password_step(b: TestClient, password: str | None = None):
    return b.post("/auth/login", json={"email": EMAIL, "password": password or config.staff_secret("analyst_password")})


def sign_in(b: TestClient, totp_code: str | None = None):
    r = password_step(b)
    assert r.status_code == 200 and r.json()["mfa_required"], r.text
    r = b.post("/auth/mfa", json={"pending_session": r.json()["pending_session"], "code": totp_code or code()})
    assert r.status_code == 200, r.text
    return r


def test_analyst_routes_need_a_signed_in_analyst():
    b = browser()
    assert b.get("/backoffice/reviews?status=HELD").status_code == 401
    assert b.post("/backoffice/reviews/rv_x/decision", json={"decision": "APPROVE", "reason": "anyone"}).status_code == 401
    page = b.get("/backoffice", follow_redirects=False)
    assert page.status_code == 303 and page.headers["location"].startswith("/login")


def test_password_alone_is_not_enough():
    b = browser()
    r = password_step(b)
    assert r.status_code == 200 and "pending_session" in r.json()   # MFA required (pending session)
    assert b.get("/backoffice/reviews?status=HELD").status_code == 401   # ... but no session until the code is checked


def test_password_then_code_signs_in_with_a_hardened_cookie_and_returns_the_role_home():
    b = browser()
    r = sign_in(b)
    cookie = r.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=strict" in cookie
    assert r.json() == {"email": EMAIL, "role": "ANALYST", "home": "/backoffice"}
    assert b.get("/backoffice/reviews?status=HELD").status_code == 200
    assert b.get("/auth/me").json() == {"email": EMAIL, "role": "ANALYST"}
    assert b.get("/backoffice", follow_redirects=False).status_code == 200


def test_wrong_password_and_unknown_user_look_the_same():
    b = browser()
    wrong = password_step(b, "not-the-password")
    unknown = b.post("/auth/login", json={"email": "nobody@example.com", "password": "x"})
    assert wrong.status_code == unknown.status_code == 401
    assert wrong.json()["error"]["message"] == unknown.json()["error"]["message"] == "Invalid email, password or code"


def test_wrong_code_rejected():
    b = browser()
    ch = password_step(b).json()["pending_session"]
    bad = "000000" if code() != "000000" else "111111"
    assert b.post("/auth/mfa", json={"pending_session": ch, "code": bad}).status_code == 401
    assert b.post("/auth/mfa", json={"pending_session": ch, "code": "abc"}).status_code == 401


def test_a_code_cannot_be_used_twice():
    used = code()
    sign_in(browser(), used)
    second = TestClient(spg.app)                      # the same code again, from another browser
    ch = password_step(second).json()["pending_session"]
    assert second.post("/auth/mfa", json={"pending_session": ch, "code": used}).status_code == 401


def test_forged_pending_session_rejected():
    b = browser()
    ch = password_step(b).json()["pending_session"]
    body, sig = ch.split(".")
    forged = b64(canonical({"u": EMAIL, "exp": int(time.time()) + 999, "n": "x"})) + "." + sig
    assert b.post("/auth/mfa", json={"pending_session": forged, "code": code()}).status_code == 401


def test_five_failures_lock_the_account():
    b = browser()
    for _ in range(5):
        assert password_step(b, "wrong").status_code == 401   # failed count + 1 (lock after 5)
    locked = password_step(b)                                  # even the right password is refused now
    assert locked.status_code == 429 and locked.json()["error"]["code"] == "locked"


def test_sessions_end_after_15_minutes_idle():
    b = browser()
    sign_in(b)
    with closing(schema.connect()) as c, c:
        c.execute("UPDATE staff_session SET last_seen = last_seen - 16*60")
    assert b.get("/backoffice/reviews?status=HELD").status_code == 401


def test_sign_out_ends_the_session():
    b = browser()
    sign_in(b)
    assert b.post("/auth/logout").status_code == 200
    assert b.get("/backoffice/reviews?status=HELD").status_code == 401


def test_password_is_argon2id_and_totp_secret_is_encrypted():
    with closing(schema.connect()) as c:
        u = c.execute("SELECT * FROM staff_user WHERE email=?", (EMAIL,)).fetchone()
    assert u["password_hash"].startswith("$argon2id$")
    assert config.staff_secret("analyst_totp") not in u["totp_secret"]
    assert config.staff_secret("analyst_password") not in u["password_hash"]


def test_sign_in_events_use_the_names_in_figure_12():
    b = browser()
    with closing(schema.connect()) as c, c:
        c.execute("DELETE FROM audit_event")           # start a clean chain (another test edits an entry on purpose)
        c.execute("DELETE FROM sqlite_sequence WHERE name='audit_event'")
    password_step(b, "wrong")
    sign_in(b)
    with closing(schema.connect()) as c:
        actions = [r["action"] for r in c.execute("SELECT action FROM audit_event ORDER BY seq")]
        assert AuditEvent.verify_chain(c)["ok"]
    assert "login.failed" in actions and "login.success" in actions


# ------------------------------------------------------------------ demo-only routes
DEMO_ROUTES = [("GET", "/api/security"), ("POST", "/api/demo/reset"), ("POST", "/api/demo/tamper/payment/ps_none"),
               ("GET", "/security"), ("GET", "/api/dev/authenticator"), ("GET", "/dev/authenticator"),
               ("GET", "/api/dev/inbox"), ("GET", "/dev/inbox")]


def test_demo_routes_answer_404_when_demo_mode_is_off(monkeypatch):
    monkeypatch.setattr(config, "DEMO_MODE", False)
    b = TestClient(spg.app)
    for method, path in DEMO_ROUTES:
        assert b.request(method, path).status_code == 404, path


def test_demo_routes_work_in_demo_mode_and_the_virtual_authenticator_matches():
    b = TestClient(spg.app)
    for method, path in DEMO_ROUTES:
        assert b.request(method, path).status_code == 200, path
    d = b.get("/api/dev/authenticator").json()
    assert d["code"] == code() and d["qr_image"].startswith("data:image/svg+xml") and d["email"] == EMAIL


# ------------------------------------------------------------------ browser headers
def test_pages_cannot_be_framed_and_may_frame_only_the_vault():
    h = TestClient(spg.app).get("/").headers
    assert h["x-frame-options"] == "DENY" and h["x-content-type-options"] == "nosniff"
    csp = h["content-security-policy"]
    assert "frame-ancestors 'none'" in csp and f"frame-src {config.VAULT_ORIGIN}" in csp


def test_vault_fields_may_be_framed_only_by_the_checkout_origin():
    from vault import app as vault
    h = TestClient(vault.app).get("/fields").headers
    assert f"frame-ancestors {config.API_ORIGIN}" in h["content-security-policy"]
    assert "x-frame-options" not in h


def test_swagger_docs_still_load():
    r = TestClient(spg.app).get("/docs")
    assert r.status_code == 200 and "content-security-policy" not in r.headers
