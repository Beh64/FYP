"""Back-office sign-in (password + TOTP), sessions, lockout, demo-only routes and browser headers."""
import json
import re
import time

import pyotp
import pytest
from fastapi.testclient import TestClient

from api import app as spg
from common import config

USER = config.DEMO_ANALYST_USER


def browser() -> TestClient:
    """A new browser with no cookies. Also forgets earlier code use and failures so tests do not affect each other."""
    with spg.closing(spg.db()) as c, c:
        c.execute("UPDATE staff_user SET last_totp_step=0")
        c.execute("DELETE FROM login_attempt")
        c.execute("DELETE FROM staff_session")
    return TestClient(spg.app)


def code() -> str:
    return pyotp.TOTP(config.staff_secret("analyst_totp")).now()


def password_step(b: TestClient, password: str | None = None):
    return b.post("/v1/auth/login", json={"username": USER, "password": password or config.staff_secret("analyst_password")})


def sign_in(b: TestClient, totp_code: str | None = None):
    r = password_step(b)
    assert r.status_code == 200 and r.json()["mfa_required"], r.text
    r = b.post("/v1/auth/mfa", json={"challenge": r.json()["challenge"], "code": totp_code or code()})
    assert r.status_code == 200, r.text
    return r


def test_analyst_routes_need_a_signed_in_analyst():
    b = browser()
    assert b.get("/api/reviews").status_code == 401
    assert b.post("/v1/reviews/pi_x/decision", json={"decision": "approve", "reason": "anyone"}).status_code == 401
    page = b.get("/analyst", follow_redirects=False)
    assert page.status_code == 303 and page.headers["location"].startswith("/login")


def test_password_alone_is_not_enough():
    b = browser()
    assert password_step(b).status_code == 200      # first factor accepted ...
    assert b.get("/api/reviews").status_code == 401  # ... but no session until the code is checked


def test_password_then_code_signs_in_with_a_hardened_cookie():
    b = browser()
    r = sign_in(b)
    cookie = r.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=strict" in cookie
    assert b.get("/api/reviews").status_code == 200
    assert b.get("/api/auth/me").json() == {"username": USER, "role": "ANALYST"}
    assert b.get("/analyst", follow_redirects=False).status_code == 200


def test_wrong_password_and_unknown_user_look_the_same():
    b = browser()
    wrong = password_step(b, "not-the-password")
    unknown = b.post("/v1/auth/login", json={"username": "nobody", "password": "x"})
    assert wrong.status_code == unknown.status_code == 401
    assert wrong.json() == unknown.json()


def test_wrong_code_rejected():
    b = browser()
    ch = password_step(b).json()["challenge"]
    bad = "000000" if code() != "000000" else "111111"
    assert b.post("/v1/auth/mfa", json={"challenge": ch, "code": bad}).status_code == 401
    assert b.post("/v1/auth/mfa", json={"challenge": ch, "code": "abc"}).status_code == 401


def test_a_code_cannot_be_used_twice():
    used = code()
    sign_in(browser(), used)
    second = TestClient(spg.app)                      # the same code again, from another browser
    ch = password_step(second).json()["challenge"]
    assert second.post("/v1/auth/mfa", json={"challenge": ch, "code": used}).status_code == 401


def test_forged_challenge_rejected():
    b = browser()
    ch = password_step(b).json()["challenge"]
    body, sig = ch.split(".")
    forged = spg.b64(spg.canonical({"u": USER, "exp": int(time.time()) + 999, "n": "x"})) + "." + sig
    assert b.post("/v1/auth/mfa", json={"challenge": forged, "code": code()}).status_code == 401


def test_five_failures_lock_the_account():
    b = browser()
    for _ in range(5):
        assert password_step(b, "wrong").status_code == 401
    locked = password_step(b)                          # even the right password is refused now
    assert locked.status_code == 429


def test_sessions_end_after_15_minutes_idle():
    b = browser()
    sign_in(b)
    with spg.closing(spg.db()) as c, c:
        c.execute("UPDATE staff_session SET last_seen = last_seen - 16*60")
    assert b.get("/api/reviews").status_code == 401


def test_sign_out_ends_the_session():
    b = browser()
    sign_in(b)
    assert b.post("/v1/auth/logout").status_code == 200
    assert b.get("/api/reviews").status_code == 401


def test_password_is_argon2id_and_totp_secret_is_encrypted():
    with spg.closing(spg.db()) as c:
        u = c.execute("SELECT * FROM staff_user WHERE username=?", (USER,)).fetchone()
    assert u["password_hash"].startswith("$argon2id$")
    assert config.staff_secret("analyst_totp") not in u["totp_secret"]
    assert config.staff_secret("analyst_password") not in u["password_hash"]


def test_sign_in_events_are_in_the_audit_chain():
    b = browser()
    with spg.closing(spg.db()) as c, c:
        c.execute("DELETE FROM audit_event")           # start a clean chain (another test edits an entry on purpose)
        c.execute("DELETE FROM sqlite_sequence WHERE name='audit_event'")
    password_step(b, "wrong")
    sign_in(b)
    with spg.closing(spg.db()) as c:
        actions = [r["action"] for r in c.execute("SELECT action FROM audit_event ORDER BY seq")]
        assert spg.verify_chain(c)["ok"]
    assert "auth.login_failed" in actions and "auth.login" in actions


# ------------------------------------------------------------------ demo-only routes
DEMO_ROUTES = [("GET", "/api/security"), ("POST", "/api/demo/reset"), ("POST", "/api/demo/tamper/payment/pi_none"),
               ("GET", "/security"), ("GET", "/api/dev/authenticator"), ("GET", "/dev/authenticator")]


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
    assert d["code"] == code() and d["qr_image"].startswith("data:image/svg+xml")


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


def test_every_link_on_the_verify_page_exists():
    html = (config.WEB / "verify.html").read_text()
    for href in re.findall(r'href="(/[^"]+)"', html):
        if href.startswith(("/static", "/docs")):
            continue
        assert TestClient(spg.app).get(href, follow_redirects=False).status_code in (200, 303), href
