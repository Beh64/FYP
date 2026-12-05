"""End to end: starts all three services on spare ports and runs every payment flow."""
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path

import httpx
import pytest

ROOT = Path(__file__).resolve().parent.parent
PORTS = {"SPG_API_PORT": 18000, "SPG_VAULT_PORT": 18001, "SPG_BANK_PORT": 18002}
API, VAULT, BANK = (f"http://127.0.0.1:{p}" for p in PORTS.values())


def _free(port):
    with socket.socket() as s:
        return s.connect_ex(("127.0.0.1", port)) != 0


@pytest.fixture(scope="module")
def stack():
    if not all(_free(p) for p in PORTS.values()):
        pytest.skip("ports 18000-18002 are busy")
    tmp = tempfile.mkdtemp(prefix="spg-e2e-")
    env = {**os.environ, **{k: str(v) for k, v in PORTS.items()},
           "SPG_KEYS": str(Path(tmp) / "keys"), "SPG_DATA": str(Path(tmp) / "data")}
    # create the keys once first, then start each service (stopped one by one below)
    subprocess.run([sys.executable, "-c", "from common import config; config.ensure_keys()"], cwd=ROOT, env=env, check=True)
    procs = [subprocess.Popen([sys.executable, "-m", "uvicorn", app, "--port", str(PORTS[port]), "--log-level", "warning"],
                              cwd=ROOT, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
             for app, port in (("bank_sim.app:app", "SPG_BANK_PORT"), ("vault.app:app", "SPG_VAULT_PORT"),
                               ("api.app:app", "SPG_API_PORT"))]
    try:
        for _ in range(80):
            try:
                if all(httpx.get(u + "/health").status_code == 200 for u in (API, VAULT, BANK)):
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


def secret(env, name):
    return (Path(env["SPG_KEYS"]) / f"{name}.key").read_bytes()


def merchant_post(env, path, body, idem=None):
    from common.crypto import hmac_sha256
    raw = json.dumps(body).encode()
    ts = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    return httpx.post(API + path, content=raw, timeout=20, headers={
        "X-Api-Key": "pk_sandbox_demo", "X-Timestamp": ts, "Idempotency-Key": idem or str(uuid.uuid4()),
        "X-Signature": hmac_sha256(secret(env, "merchant_secret"), ts.encode() + b"." + raw),
        "Content-Type": "application/json"})


def new_payment(env, amount):
    r = merchant_post(env, "/v1/payments", {"amount_cents": amount, "currency": "SGD", "order_reference": "E2E"})
    assert r.status_code == 201, r.text
    pid = r.json()["payment_id"]
    return pid, httpx.get(f"{API}/api/checkout/{pid}").json()["session_token"]


def pay_card(pid, st, pan="4242424242424242"):
    tok = httpx.post(VAULT + "/tokens", json={"pan": pan, "exp": "12/30", "cvc": "123"}).json()
    return httpx.post(f"{API}/v1/payments/{pid}/card", timeout=30,
                      json={"session_token": st, "card_token": tok["token"], "last4": tok["last4"], "brand": tok["brand"]})


def accounts():
    return {a["id"]: a for a in httpx.get(BANK + "/app/accounts").json()}


def status(pid):
    return httpx.get(f"{API}/api/payments/{pid}").json()


def test_card_allow_moves_money_and_signs_receipt(stack):
    before = accounts()["acct_cust_alice"]["balance_cents"]
    pid, st = new_payment(stack, 1290)
    r = pay_card(pid, st)
    assert r.json()["status"] == "settled", r.text
    assert accounts()["acct_cust_alice"]["balance_cents"] == before - 1290
    p = status(pid)
    assert httpx.post(API + "/v1/receipts/verify", json={"receipt": p["receipt"],
                                                        "signature": p["receipt_signature"]}).json()["valid"]


def test_card_stepup_then_capture(stack):
    pid, st = new_payment(stack, 14900)
    d = pay_card(pid, st).json()
    assert d["status"] == "requires_action"
    assert httpx.post(f"{API}/v1/payments/{pid}/stepup", json={"session_token": st, "otp": "000000"}).status_code in (200, 400)
    r = httpx.post(f"{API}/v1/payments/{pid}/stepup", timeout=30, json={"session_token": st, "otp": d["dev_otp"]})
    assert r.json()["status"] == "settled", r.text


def test_held_then_analyst_approves(stack):
    pid, st = new_payment(stack, 34900)
    assert pay_card(pid, st).json()["status"] == "held"
    assert accounts()["acct_cust_alice"]["reserved_cents"] >= 34900   # funds reserved, not taken
    r = httpx.post(f"{API}/v1/reviews/{pid}/decision", timeout=30, json={"decision": "approve", "reason": "confirmed"})
    assert r.json()["status"] == "settled"


def test_block_releases_hold(stack):
    pid, st = new_payment(stack, 90000)
    assert pay_card(pid, st).json()["status"] == "blocked"
    assert accounts()["acct_cust_alice"]["reserved_cents"] == 0


def test_insufficient_funds_and_blocked_card(stack):
    pid, st = new_payment(stack, 14900)
    r = pay_card(pid, st, pan="5555555555554444")   # Bob has S$50
    assert r.status_code == 402 and r.json()["reason"] == "insufficient_funds"
    pid, st = new_payment(stack, 1290)
    assert pay_card(pid, st, pan="4000000000000002").json()["reason"] == "do_not_honour"


def test_paynow_qr_through_bank_app(stack):
    pid, st = new_payment(stack, 1290)
    qr = httpx.post(f"{API}/v1/paynow/{pid}/qr", json={"session_token": st}).json()
    r = httpx.post(BANK + "/app/pay", timeout=30, json={"payload": qr["qr_payload"], "account_id": "acct_cust_carol"})
    assert r.json()["status"] == "settled", r.text
    assert status(pid)["method"] == "paynow_qr"


def test_refund_partial_then_full_and_webhooks(stack):
    pid, st = new_payment(stack, 1290)
    pay_card(pid, st)
    assert merchant_post(stack, "/v1/refunds", {"payment_id": pid, "amount_cents": 290}).json()["payment_status"] == "settled"
    r = merchant_post(stack, "/v1/refunds", {"payment_id": pid, "amount_cents": 1000}, idem="rf-full")
    assert r.json()["payment_status"] == "refunded"
    again = merchant_post(stack, "/v1/refunds", {"payment_id": pid, "amount_cents": 1000}, idem="rf-full")
    assert again.json().get("replayed")                               # idempotent: no second refund
    hooks = httpx.get(API + "/demo/orders").json()["webhooks"]
    assert hooks and all(h["verified"] for h in hooks)


def test_ledger_conserved_and_chain_intact(stack):
    s = httpx.get(API + "/api/security").json()
    assert s["ledger"]["check"]["ok"] and s["audit"]["ok"]
