"""End to end: starts the acquirer, vault, api and worker on spare ports and runs every payment flow.

The "flow fidelity" tests at the bottom compare what each payment reports, step by step, with the sequence diagrams in
the technical documentation (common/bce.py holds the spec: every arrow's number, source, target and text).
"""
import json
import os
import re
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from pathlib import Path

import httpx
import pyotp
import pytest

import flowcheck
from common import bce

ROOT = Path(__file__).resolve().parent.parent
PORTS = {"SPG_API_PORT": 18000, "SPG_VAULT_PORT": 18001, "SPG_ACQUIRER_PORT": 18002}
API, VAULT, ACQUIRER = (f"http://127.0.0.1:{p}" for p in PORTS.values())
CARD = "4242424242424242"
LATE_APPROVED, LATE_DECLINED = "4000000000000119", "4000000000000259"


def _free(port):
    with socket.socket() as s:
        return s.connect_ex(("127.0.0.1", port)) != 0


@pytest.fixture(scope="module")
def stack():
    if not all(_free(p) for p in PORTS.values()):
        pytest.skip("ports 18000-18002 are busy")
    tmp = tempfile.mkdtemp(prefix="spg-e2e-")
    env = {**os.environ, **{k: str(v) for k, v in PORTS.items()},
           "SPG_KEYS": str(Path(tmp) / "keys"), "SPG_DATA": str(Path(tmp) / "data"),
           "SPG_SWEEP_SECONDS": "3600",        # the tests trigger the sweeper themselves, not the timer
           "SPG_ACQUIRER_TIMEOUT": "1",        # "no reply in 10 s" becomes 1 s, a late card answers after 3 s
           "SPG_UNKNOWN_AFTER": "1",           # the worker reconciles UNKNOWN payments after 1 s, not 1 min
           "SPG_WEBHOOK_BACKOFF": "1,1,1,1,1", "SPG_WORKER_POLL": "0.2"}
    subprocess.run([sys.executable, "-c", "from common import config; config.ensure_keys()"], cwd=ROOT, env=env, check=True)
    uvi = lambda app, port: [sys.executable, "-m", "uvicorn", app, "--port", str(PORTS[port]), "--log-level", "warning"]
    procs = [subprocess.Popen(cmd, cwd=ROOT, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
             for cmd in (uvi("acquirer_sim.app:app", "SPG_ACQUIRER_PORT"), uvi("vault.app:app", "SPG_VAULT_PORT"),
                         uvi("api.app:app", "SPG_API_PORT"), [sys.executable, "-m", "worker.app"])]
    try:
        for _ in range(80):
            try:
                if all(httpx.get(u + "/health").status_code == 200 for u in (API, VAULT, ACQUIRER)):
                    break
            except httpx.HTTPError:
                pass
            time.sleep(0.25)
        else:
            pytest.fail("services did not start")
        yield env
    finally:
        for p in procs:
            p.terminate()
        for p in procs:
            p.wait()


@pytest.fixture(autouse=True)
def clean(stack):
    """Every test starts with empty payments, so one test's payments cannot raise another's fraud score
    (the velocity rule counts a card's recent attempts)."""
    assert httpx.post(API + "/api/demo/reset", timeout=20).status_code == 200


@pytest.fixture(scope="module")
def analyst(stack):
    """A fraud analyst signed in the way a person does: password, then the code from the authenticator."""
    keys = Path(stack["SPG_KEYS"])
    client = httpx.Client(timeout=30)
    r = client.post(API + "/auth/login", json={"email": "analyst@spg.example",
                                               "password": (keys / "analyst_password.txt").read_text().strip()})
    assert r.status_code == 200, r.text
    code = pyotp.TOTP((keys / "analyst_totp.txt").read_text().strip()).now()
    r = client.post(API + "/auth/mfa", json={"pending_session": r.json()["pending_session"], "code": code})
    assert r.status_code == 200, r.text
    yield client
    client.close()


def secret(env, name):
    return (Path(env["SPG_KEYS"]) / f"{name}.key").read_bytes()


def internal(env):
    return {"X-Internal-Token": secret(env, "internal_token").hex()}


def merchant_post(env, path, body, idem=None):
    from common.crypto import hmac_sha256
    raw = json.dumps(body).encode()
    ts = str(int(time.time()))
    return httpx.post(API + path, content=raw, timeout=20, headers={
        "SPG-Key": "pk_test_demo_store", "SPG-Timestamp": ts, "Idempotency-Key": idem or str(uuid.uuid4()),
        "SPG-Signature": hmac_sha256(secret(env, "merchant_secret"), ts.encode() + b"." + raw),
        "Content-Type": "application/json"})


def new_payment(env, amount, methods=("card", "paynow")):
    r = merchant_post(env, "/v1/payment_sessions", {"amount_cents": amount, "currency": "SGD", "order_reference": "E2E",
                                                    "payment_methods": list(methods)})
    assert r.status_code == 201, r.text
    pid = r.json()["id"]
    html = httpx.get(f"{API}/checkout/{pid}").text
    return pid, json.loads(re.search(r"const S = (\{.*?\});", html).group(1))["session_token"]


def pay_card(pid, st, pan=CARD, email="shopper@example.com", spoof=None):
    """`spoof` adds fields a malicious browser might send (the server must ignore them)."""
    tok = httpx.post(VAULT + "/tokens", json={"pan": pan, "exp": "12/30", "cvc": "123"}).json()
    return httpx.post(f"{API}/checkout/{pid}/confirm", timeout=30,
                      json={"session_token": st, "card_token": tok["token"], "email": email, **(spoof or {})})


def status(pid):
    return httpx.get(f"{API}/checkout/{pid}/status").json()


def steps(pid, fig):
    return sorted(t["step"] for t in status(pid)["trace"] if t["fig"] == fig)


def calls(pid, fig):
    """The recorded steps that are calls (a return arrow is recorded only if the spec marks it seen)."""
    return [n for n in steps(pid, fig) if bce.FIGURES[fig][n - 1].kind != "return"]


def inbox():
    return httpx.get(API + "/api/dev/inbox").json()


def emailed_code(to="shopper@example.com"):
    mail = next(m for m in inbox() if m["to_addr"] == to and "verification code" in m["subject"])
    return re.search(r"\b(\d{6})\b", mail["body"]).group(1)


def wait_for(fn, timeout=15, what="condition"):
    end = time.time() + timeout
    while time.time() < end:
        out = fn()
        if out:
            return out
        time.sleep(0.2)
    pytest.fail(f"timed out waiting for {what}")


def set_deadline(env, pid, seconds_from_now):
    """Move a payment's sweeper deadline (as if that much time had passed)."""
    with sqlite3.connect(Path(env["SPG_DATA"]) / "spg.db", timeout=10) as c:
        c.execute("UPDATE payment SET state_deadline=? WHERE id=?", (time.time() + seconds_from_now, pid))


def sweep(env):
    r = httpx.post(API + "/internal/sweep", headers=internal(env), timeout=30)
    assert r.status_code == 200, r.text
    return r.json()["changed"]


def acquirer_auths(env, pid):
    rows = httpx.get(ACQUIRER + "/debug/auths", headers=internal(env)).json()
    return [r for r in rows if r["payment_ref"] == pid]


# =================================================================== payments
def test_card_allow_succeeds_with_signed_receipt_and_the_worker_delivers_the_webhook(stack):
    pid, st = new_payment(stack, 1290)
    r = pay_card(pid, st)
    assert r.json()["state"] == "SUCCEEDED", r.text
    p = status(pid)
    assert p["receipt"]["paid_with"] == "Visa **** 4242" and p["auth_code"] and p["integrity_ok"]
    assert httpx.post(API + "/v1/receipts/verify", json={"receipt": p["receipt"], "signature": p["receipt_signature"]}).json()["valid"]
    hooks = wait_for(lambda: [h for h in httpx.get(API + "/demo/orders").json()["webhooks"] if h["type"] == "payment.succeeded"],
                     what="the worker to deliver payment.succeeded")
    assert hooks[0]["verified"] and hooks[0]["payment_id"] == pid     # HMAC-SHA256 checked by the merchant


def test_card_details_on_the_receipt_come_from_the_vault_not_the_browser(stack):
    pid, st = new_payment(stack, 1290)
    assert pay_card(pid, st, spoof={"last4": "0000", "brand": "AmericanExpress"}).json()["state"] == "SUCCEEDED"
    p = status(pid)
    assert p["card"] == "Visa **** 4242" and p["receipt"]["paid_with"] == "Visa **** 4242"


def test_the_receipt_is_emailed_by_the_worker(stack):
    pid, st = new_payment(stack, 1290)
    pay_card(pid, st, email="receipt@example.com")
    mail = wait_for(lambda: next((m for m in inbox() if m["to_addr"] == "receipt@example.com" and m["sent_at"]), None),
                    what="the receipt email")
    assert "Your receipt" in mail["subject"] and "S$12.90" in mail["body"]


def test_stepup_code_is_emailed_never_returned_and_then_the_payment_succeeds(stack):
    pid, st = new_payment(stack, 14900)
    d = pay_card(pid, st).json()
    assert d["state"] == "REQUIRES_ACTION" and "dev_otp" not in json.dumps(d) and not re.search(r"\b\d{6}\b", json.dumps(d))
    code = emailed_code()
    wrong = httpx.post(f"{API}/checkout/{pid}/verify", json={"session_token": st, "code": "000001" if code != "000001" else "000002"})
    assert wrong.status_code == 400 and wrong.json()["error"]["code"] == "wrong_code"
    r = httpx.post(f"{API}/checkout/{pid}/verify", timeout=30, json={"session_token": st, "code": code})
    assert r.status_code == 200 and r.json()["state"] == "SUCCEEDED", r.text


def test_three_wrong_codes_block_the_payment_and_add_it_to_the_review_queue(stack, analyst):
    pid, st = new_payment(stack, 14900)
    assert pay_card(pid, st).json()["state"] == "REQUIRES_ACTION"
    real = emailed_code()
    wrong = "000001" if real != "000001" else "000002"
    for _ in range(2):
        assert httpx.post(f"{API}/checkout/{pid}/verify", json={"session_token": st, "code": wrong}).status_code == 400
    last = httpx.post(f"{API}/checkout/{pid}/verify", json={"session_token": st, "code": wrong})
    assert last.status_code == 200 and last.json()["state"] == "BLOCKED"
    queue = analyst.get(API + "/backoffice/reviews?status=BLOCKED").json()
    assert [q["payment_id"] for q in queue] == [pid] and queue[0]["opened_for"] == "stepup_failed"


def test_expired_stepup_code_cancels_the_payment(stack):
    pid, st = new_payment(stack, 14900)
    pay_card(pid, st)
    code = emailed_code()
    set_deadline(stack, pid, -10)                       # five minutes have passed
    r = httpx.post(f"{API}/checkout/{pid}/verify", timeout=30, json={"session_token": st, "code": code})
    assert r.status_code == 400 and r.json()["error"]["code"] == "code_expired"
    assert status(pid)["state"] == "BLOCKED"


def test_sweeper_blocks_an_abandoned_stepup_and_expires_an_unreviewed_hold(stack):
    a, sa = new_payment(stack, 14900)
    assert pay_card(a, sa).json()["state"] == "REQUIRES_ACTION"
    assert sweep(stack) == []                           # not due yet: nothing is touched
    set_deadline(stack, a, -10)
    assert a in sweep(stack) and status(a)["state"] == "BLOCKED"
    b, sb = new_payment(stack, 34900)
    assert pay_card(b, sb, email="b@example.com").json()["state"] == "HELD"
    set_deadline(stack, b, -10)
    assert b in sweep(stack) and status(b)["state"] == "EXPIRED"


def test_held_payment_is_not_charged_until_the_analyst_approves(stack, analyst):
    pid, st = new_payment(stack, 34900)
    assert pay_card(pid, st).json()["state"] == "HELD"
    assert acquirer_auths(stack, pid) == []             # nothing has gone to the acquirer yet
    queue = analyst.get(API + "/backoffice/reviews?status=HELD").json()
    assert [q["payment_id"] for q in queue] == [pid] and queue[0]["card"] == "Visa **** 4242"
    assert "4242424242424242" not in json.dumps(queue)  # masked card only
    r = analyst.post(f"{API}/backoffice/reviews/{queue[0]['id']}/decision", json={"decision": "APPROVE", "reason": "confirmed"})
    assert r.json()["state"] == "SUCCEEDED"
    assert len(acquirer_auths(stack, pid)) == 1
    actors = {e["actor"] for e in httpx.get(API + "/api/security").json()["events"] if e["action"] == "review.approve"}
    assert actors == {"analyst:analyst@spg.example"}    # the decision is attributed to the signed-in analyst


def test_analyst_reject_blocks_and_nothing_reaches_the_acquirer(stack, analyst):
    pid, st = new_payment(stack, 34900)
    pay_card(pid, st)
    rid = analyst.get(API + "/backoffice/reviews?status=HELD").json()[0]["id"]
    assert analyst.post(f"{API}/backoffice/reviews/{rid}/decision", json={"decision": "REJECT", "reason": "not the owner"}).json()["state"] == "BLOCKED"
    assert acquirer_auths(stack, pid) == []
    assert analyst.post(f"{API}/backoffice/reviews/{rid}/decision", json={"decision": "APPROVE", "reason": "again"}).status_code == 409


def test_nobody_can_decide_a_held_payment_without_signing_in(stack):
    pid, st = new_payment(stack, 34900)
    assert pay_card(pid, st).json()["state"] == "HELD"
    r = httpx.post(f"{API}/backoffice/reviews/rv_any/decision", json={"decision": "APPROVE", "reason": "I am an attacker"})
    assert r.status_code == 401
    assert httpx.get(API + "/backoffice/reviews?status=HELD").status_code == 401
    assert status(pid)["state"] == "HELD"


def test_score_85_or_more_blocks(stack):
    pid, st = new_payment(stack, 90000)
    assert pay_card(pid, st).json()["state"] == "BLOCKED"
    assert acquirer_auths(stack, pid) == []


def test_declines_and_the_bank_limit(stack):
    pid, st = new_payment(stack, 1290)
    d = pay_card(pid, st, pan="4000000000000002").json()
    assert d["state"] == "FAILED" and d["decline_reason"] == "do_not_honour"
    pid, st = new_payment(stack, 1290)
    assert pay_card(pid, st, pan="5555555555554444").json()["state"] == "SUCCEEDED"          # S$12.90 is within S$50
    pid, st = new_payment(stack, 5100)
    assert pay_card(pid, st, pan="5555555555554444").json()["decline_reason"] == "insufficient_funds"


def test_a_run_of_declined_attempts_raises_the_score_of_the_next_payment(stack):
    """Card testing: three declines on one card, then the fourth use of it inside ten minutes."""
    for _ in range(3):
        pid, st = new_payment(stack, 1290)
        assert pay_card(pid, st, pan="4000000000009995").json()["state"] == "FAILED"
    pid, st = new_payment(stack, 1290)
    d = pay_card(pid, st, pan="4000000000009995").json()
    assert d["state"] == "REQUIRES_ACTION"
    assert "VELOCITY_CARD_10M" in [r["code"] for r in d["risk"]["reasons"]]
    assert [r["label"] for r in d["risk"]["reasons"] if r["code"] == "VELOCITY_CARD_10M"] == ["Card used 4 times in 10 minutes"]


def test_a_card_token_cannot_pay_for_two_payments(stack):
    tok = httpx.post(VAULT + "/tokens", json={"pan": CARD, "exp": "12/30", "cvc": "123"}).json()["token"]
    body = lambda st: {"session_token": st, "card_token": tok, "email": "a@example.com"}
    a, sa = new_payment(stack, 1290)
    assert httpx.post(f"{API}/checkout/{a}/confirm", json=body(sa), timeout=30).json()["state"] == "SUCCEEDED"
    b, sb = new_payment(stack, 1290)
    assert httpx.post(f"{API}/checkout/{b}/confirm", json=body(sb), timeout=30).json()["state"] == "FAILED"
    assert status(b)["decline_reason"] == "card_token_invalid"


# =================================================================== UNKNOWN and reconciliation (Figure 16)
def test_no_reply_in_time_is_unknown_then_reconciled_and_never_resubmitted(stack):
    pid, st = new_payment(stack, 1290)
    d = pay_card(pid, st, pan=LATE_APPROVED).json()
    assert d["state"] == "UNKNOWN"                                      # no reply in 10 s (1 s here)
    assert status(pid)["receipt"] is None                               # nothing is claimed yet
    final = wait_for(lambda: status(pid)["state"] != "UNKNOWN" and status(pid), what="reconciliation")
    assert final["state"] == "SUCCEEDED" and final["receipt"] and final["auth_code"]
    assert len(acquirer_auths(stack, pid)) == 1                         # the payment was authorised once, never again
    assert [10, 11, 12, 15, 16, 17] == [s for s in calls(pid, 16) if s >= 10]


def test_reconciliation_can_also_find_a_decline(stack):
    pid, st = new_payment(stack, 1290)
    assert pay_card(pid, st, pan=LATE_DECLINED).json()["state"] == "UNKNOWN"
    final = wait_for(lambda: status(pid)["state"] != "UNKNOWN" and status(pid), what="reconciliation")
    assert final["state"] == "FAILED" and final["decline_reason"] == "do_not_honour"


# =================================================================== PayNow (Figure 17)
def paynow(env, pid, st):
    r = httpx.post(f"{API}/checkout/{pid}/paynow", json={"session_token": st})
    assert r.status_code == 200, r.text
    return r.json()


def test_paynow_through_the_banking_app_and_a_worker_delivered_webhook(stack):
    pid, st = new_payment(stack, 1290)
    qr = paynow(stack, pid, st)
    r = httpx.post(ACQUIRER + "/app/pay", timeout=30, json={"payload": qr["qr_payload"]})
    assert r.json()["state"] == "SUCCEEDED", r.text
    assert status(pid)["method"] == "paynow"
    wait_for(lambda: any(h["payment_id"] == pid and h["verified"] for h in httpx.get(API + "/demo/orders").json()["webhooks"]),
             what="the signed webhook")
    assert len(acquirer_auths(stack, pid)) == 1                         # the bank has the payment on record


def test_paynow_is_not_offered_for_a_risky_payment(stack):
    pid, st = new_payment(stack, 34900)
    r = httpx.post(f"{API}/checkout/{pid}/paynow", json={"session_token": st})
    assert r.status_code == 409 and r.json()["error"]["code"] == "paynow_not_available"


# =================================================================== refunds
def test_refund_partial_then_full_and_webhooks(stack):
    pid, st = new_payment(stack, 1290)
    pay_card(pid, st)
    assert merchant_post(stack, "/v1/refunds", {"payment_id": pid, "amount_cents": 290}).json()["payment_state"] == "SUCCEEDED"
    r = merchant_post(stack, "/v1/refunds", {"payment_id": pid, "amount_cents": 1000}, idem="rf-full")
    assert r.json()["payment_state"] == "REFUNDED"
    again = merchant_post(stack, "/v1/refunds", {"payment_id": pid, "amount_cents": 1000}, idem="rf-full")
    assert again.json().get("replayed")                               # idempotent: no second refund
    assert merchant_post(stack, "/v1/refunds", {"payment_id": pid, "amount_cents": 1}).status_code == 409
    hooks = wait_for(lambda: [h for h in httpx.get(API + "/demo/orders").json()["webhooks"] if h["type"] == "payment.refunded"],
                     what="the refund webhooks")
    assert all(h["verified"] for h in hooks)


def test_two_simultaneous_refunds_with_the_same_key_refund_once(stack):
    pid, st = new_payment(stack, 1290)
    pay_card(pid, st)
    codes = []
    body = {"payment_id": pid, "amount_cents": 500}
    threads = [threading.Thread(target=lambda: codes.append(merchant_post(stack, "/v1/refunds", body, idem="race").status_code))
               for _ in range(2)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert 200 in codes and set(codes) <= {200, 409}, codes           # never a server error
    assert status(pid)["refunded_cents"] == 500                       # refunded once, not twice
    assert httpx.get(ACQUIRER + "/debug/auths", headers=internal(stack)).json()[0]["refunded_cents"] == 500
    other = merchant_post(stack, "/v1/refunds", {"payment_id": pid, "amount_cents": 100}, idem="race")
    assert other.status_code == 409 and other.json()["error"]["code"] == "idempotency_conflict"


def test_integrity_checksums_and_audit_chain_intact(stack):
    pid, st = new_payment(stack, 1290)
    pay_card(pid, st)
    s = httpx.get(API + "/api/security").json()
    assert s["audit"]["ok"] and all(p["integrity_ok"] for p in s["payments"])


# =================================================================== flow fidelity: the sequence diagrams, step by step
# For each figure, a real run must have recorded exactly the arrows common/bce.py marks as seen, in order, each with the
# text "SRC -> DST: text" (placeholders such as {score} filled in). `guards` names the alternatives the run took.
def rows_of(pid):
    return status(pid)["trace"]


def assert_figure(pid, fig, guards=(), skip=(), at_least=0, only=None, **values):
    got = flowcheck.recorded_lines(rows_of(pid), fig, at_least)
    want = flowcheck.expected_lines(fig, guards, skip, only, **values)
    if at_least:
        want = [w for w in want if w[0] >= at_least]
    assert got == want, f"Figure {fig}: recorded {[g[0] for g in got]}, the spec expects {[w[0] for w in want]}\n{got}\n{want}"


def states(env, pid):
    with sqlite3.connect(Path(env["SPG_DATA"]) / "spg.db") as c:
        return [r[0] for r in c.execute("SELECT to_state FROM payment_event WHERE payment_id=? ORDER BY id", (pid,))]


def test_figure_10_create_a_payment_session_and_open_the_checkout(stack):
    pid, st = new_payment(stack, 1290)
    assert_figure(pid, 10)
    assert calls(pid, 10) == [1, 2, 3, 5, 6, 7, 10, 11, 12]


def test_figure_11_enter_card_details_and_tokenise_the_card(stack):
    pid, st = new_payment(stack, 1290)
    pay_card(pid, st)                                           # the vault's arrows are added once the payment exists
    assert_figure(pid, 11)
    assert calls(pid, 11) == [1, 2, 3, 4, 5]                    # step 7 (postMessage to the page) is not recorded


def test_figure_12_confirm_score_authorise_and_issue_the_receipt(stack):
    pid, st = new_payment(stack, 1290)
    pay_card(pid, st)
    assert httpx.get(f"{API}/checkout/{pid}/outcome").status_code == 200       # the browser opens the outcome page (25)
    risk = status(pid)["risk"]                                                  # and polls its status (26)
    assert_figure(pid, 12, **flowcheck.score_values(risk))
    assert risk["score"] == 15
    assert calls(pid, 12) == [1, 2, 3, 4, 6, 7, 8, 10, 11, 12, 13, 14, 15, 18, 20, 21, 22, 23, 25, 26]
    # the sequence of states is the one drawn: CREATED -> PROCESSING -> SUCCEEDED
    assert states(stack, pid) == ["CREATED", "PROCESSING", "SUCCEEDED"]
    assert [t["text"] for t in status(pid)["trace"] if (t["fig"], t["step"]) == (12, 7)] == \
        ["PaymentController -> FraudController: score(amount, card history)"]


def test_figure_13_step_up_verification_success_and_failure(stack):
    pid, st = new_payment(stack, 14900)
    pay_card(pid, st)
    httpx.post(f"{API}/checkout/{pid}/verify", timeout=30, json={"session_token": st, "code": emailed_code()})
    risk = status(pid)["risk"]
    # success branch: the code is right, so step 19 (PROCESSING) and not steps 22 and 23 (BLOCKED, review case)
    assert_figure(pid, 13, guards=("[code correct]",), skip=(22, 23), **flowcheck.score_values(risk))
    assert calls(pid, 13) == [1, 2, 3, 5, 6, 7, 8, 13, 14, 15, 16, 17, 19]
    assert flowcheck.score_values(risk)["band"] == "Step-up"
    assert states(stack, pid) == ["CREATED", "REQUIRES_ACTION", "PROCESSING", "SUCCEEDED"]
    assert [n for n in calls(pid, 12) if 11 <= n <= 23] == [11, 12, 13, 14, 15, 18, 20, 21, 22, 23]   # "authorise as Figure 12" (the note on Figure 13 step 20)
    # failure branch: three wrong codes: step 19 is not taken, steps 22 and 23 are
    bad, sb = new_payment(stack, 14900)
    pay_card(bad, sb, email="b@example.com")
    wrong = "000001" if emailed_code("b@example.com") != "000001" else "000002"
    for _ in range(3):
        httpx.post(f"{API}/checkout/{bad}/verify", json={"session_token": sb, "code": wrong})
    assert_figure(bad, 13, guards=("[3 wrong codes, or 5 minutes passed]",), skip=(19,), **flowcheck.score_values(status(bad)["risk"]))
    assert calls(bad, 13) == [1, 2, 3, 5, 6, 7, 8, 13, 14, 15, 16, 17, 22, 23]
    assert states(stack, bad) == ["CREATED", "REQUIRES_ACTION", "BLOCKED"]


def test_figure_14_sign_in_with_mfa_failure_and_success(stack):
    keys = Path(stack["SPG_KEYS"])
    password = (keys / "analyst_password.txt").read_text().strip()
    totp = pyotp.TOTP((keys / "analyst_totp.txt").read_text().strip())
    email = "analyst@spg.example"

    def login_rows():
        with sqlite3.connect(Path(stack["SPG_DATA"]) / "spg.db") as c:
            return sorted((r[0], r[1]) for r in c.execute("SELECT step, line FROM trace WHERE payment_id=? AND fig=14", (f"login:{email}",)))

    with httpx.Client(timeout=30) as client:
        # a wrong password: the [password wrong] branch (steps 1 to 6; the generic error, step 7, is not recorded)
        assert client.post(API + "/auth/login", json={"email": email, "password": "wrong"}).status_code == 401
        assert login_rows() == flowcheck.expected_lines(14, guards=("[password wrong]",), only=(1, 2, 3, 4, 5, 6, 7))
        assert [n for n, _ in login_rows() if bce.FIGURES[14][n - 1].kind != "return"] == [1, 2, 3, 4, 5, 6]
        # the right password and a right code: the [password correct] branch, in full
        assert httpx.post(API + "/api/demo/reset").status_code == 200
        r = client.post(API + "/auth/login", json={"email": email, "password": password})
        assert r.status_code == 200
        # the next 30-second step: one a signed-in analyst has not used yet (a code works once)
        r = client.post(API + "/auth/mfa", json={"pending_session": r.json()["pending_session"], "code": totp.at(time.time() + 30)})
        assert r.status_code == 200, r.text
        assert login_rows() == flowcheck.expected_lines(14, guards=("[password correct]",), skip=(6,))   # 6 is the failure
        assert [n for n, _ in login_rows() if bce.FIGURES[14][n - 1].kind != "return"] == [1, 2, 3, 4, 5, 8, 10, 11, 12, 13, 14]


def test_figure_15_analyst_approves_a_held_payment(stack, analyst):
    pid, st = new_payment(stack, 34900)
    pay_card(pid, st)
    rid = analyst.get(API + "/backoffice/reviews?status=HELD").json()[0]["id"]
    analyst.post(f"{API}/backoffice/reviews/{rid}/decision", json={"decision": "APPROVE", "reason": "confirmed"})
    assert_figure(pid, 15, guards=("[decision is APPROVE]",))
    assert calls(pid, 15) == [1, 2, 3, 4, 5, 6, 9, 10, 11, 12, 13, 14, 15]
    assert [n for n in calls(pid, 12) if 11 <= n <= 23] == [11, 12, 13, 14, 15, 18, 20, 21, 22, 23]   # "authorise as Figure 12" (the note on Figure 15 step 16)
    assert 10 not in steps(pid, 12)                              # PROCESSING came from step 15 here, not from the allow path
    assert states(stack, pid) == ["CREATED", "HELD", "PROCESSING", "SUCCEEDED"]
    with sqlite3.connect(Path(stack["SPG_DATA"]) / "spg.db") as c:
        actions = [r[0] for r in c.execute("SELECT action FROM audit_event ORDER BY seq")]
    assert actions.index("review.approve") < actions.index("payment.processing")   # decision is logged before authorisation


def test_figure_16_webhook_delivery_and_unknown_reconciliation(stack):
    pid, st = new_payment(stack, 1290)
    pay_card(pid, st)
    wait_for(lambda: 8 in steps(pid, 16), what="delivery")
    # the webhook branch: the merchant answers 200, so step 8 (mark_delivered) and not step 9 (retry); no reconciliation
    assert_figure(pid, 16, guards=("[spg-worker finds a pending webhook]", "[merchant answers 200]"), only=(1, 2, 3, 4, 5, 6, 7, 8, 9))
    assert calls(pid, 16) == [1, 2, 3, 4, 5, 8]
    with sqlite3.connect(Path(stack["SPG_DATA"]) / "spg.db") as c:
        row = c.execute("SELECT state, attempts, event_type FROM webhook_delivery WHERE payment_id=?", (pid,)).fetchone()
    assert row == ("delivered", 1, "payment.succeeded")
    # the reconciliation branch: an UNKNOWN payment is looked up by spg-worker and settled by spg-api
    late, sl = new_payment(stack, 1290)
    pay_card(late, sl, pan=LATE_APPROVED, email="late@example.com")
    wait_for(lambda: status(late)["state"] == "SUCCEEDED", what="reconciliation")
    assert_figure(late, 16, guards=("[reconcile: a payment is UNKNOWN for more than 1 min]",), at_least=10)
    assert [s for s in calls(late, 16) if s >= 10] == [10, 11, 12, 15, 16, 17]


def test_figure_17_paynow_qr_payment_with_signed_bank_callback(stack):
    pid, st = new_payment(stack, 1290)
    qr = paynow(stack, pid, st)
    httpx.post(ACQUIRER + "/app/pay", timeout=30, json={"payload": qr["qr_payload"]})
    status(pid)                                                         # the browser polls status: step 23
    s = status(pid)
    assert_figure(pid, 17, **flowcheck.score_values(s["risk"]))
    assert calls(pid, 17) == [1, 2, 3, 4, 6, 7, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 23]
    wait_for(lambda: 8 in steps(pid, 16), what="the signed webhook (Figure 16 step 8)")
    assert states(stack, pid) == ["CREATED", "PROCESSING", "SUCCEEDED"]


def test_the_status_page_names_every_figure_from_the_spec(stack):
    pid, _ = new_payment(stack, 1290)
    assert status(pid)["figures"] == {str(k): v for k, v in bce.TITLES.items()}
    assert sorted(bce.FIGURES) == list(range(10, 18))


def test_the_audit_chain_records_each_state_change_in_order(stack):
    pid, st = new_payment(stack, 1290)
    pay_card(pid, st)
    with sqlite3.connect(Path(stack["SPG_DATA"]) / "spg.db") as c:
        actions = [r[0] for r in c.execute("SELECT action FROM audit_event ORDER BY seq")]
    assert actions == ["payment.created", "payment.processing", "payment.succeeded"]
