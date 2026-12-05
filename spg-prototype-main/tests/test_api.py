"""spg-api checks that do not need the vault or bank running."""
import json
import time
import uuid
from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient

from api import app as spg
from common import config

client = TestClient(spg.app)
SECRET = config.secret("merchant_secret")
ORDER = {"amount_cents": 1290, "currency": "SGD", "order_reference": "T-1", "methods": ["card", "paynow_qr"]}


def signed_post(path, body, secret=SECRET, ts=None, idem=None):
    raw = json.dumps(body).encode()
    return client.post(path, content=raw, headers=spg.merchant_headers(secret, raw, idem=idem or str(uuid.uuid4()), ts=ts))


def create():
    r = signed_post("/v1/payments", ORDER)
    assert r.status_code == 201, r.text
    assert r.json()["status"] == "created"
    return r.json()["payment_id"]


def test_signed_request_accepted():
    assert create().startswith("pi_")


def test_wrong_secret_rejected():
    assert signed_post("/v1/payments", ORDER, secret=b"x" * 32).status_code == 401


def test_old_timestamp_rejected():
    old = (datetime.now(timezone.utc) - timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    assert signed_post("/v1/payments", ORDER, ts=old).status_code == 401


def test_body_changed_after_signing_rejected():
    raw = json.dumps(ORDER).encode()
    h = spg.merchant_headers(SECRET, raw, idem="x1")
    assert client.post("/v1/payments", content=raw.replace(b"1290", b"1"), headers=h).status_code == 401


def test_idempotency_returns_same_payment():
    a = signed_post("/v1/payments", ORDER, idem="same-key").json()
    b = signed_post("/v1/payments", ORDER, idem="same-key").json()
    assert a["payment_id"] == b["payment_id"] and b.get("replayed")


def test_same_idempotency_key_with_a_different_request_is_a_conflict():
    assert signed_post("/v1/payments", ORDER, idem="conflict-key").status_code == 201
    r = signed_post("/v1/payments", {**ORDER, "amount_cents": 9999}, idem="conflict-key")
    assert r.status_code == 409 and "idempotency_conflict" in r.json()["detail"]


def test_get_payment_needs_merchant_signature():
    pid = create()
    assert client.get(f"/v1/payments/{pid}").status_code == 401
    h = spg.merchant_headers(SECRET, b"")
    assert client.get(f"/v1/payments/{pid}", headers=h).json()["status"] == "created"


def test_session_token_cannot_change_amount():
    pid = create()
    token = client.get(f"/api/checkout/{pid}").json()["session_token"]
    payload, sig = token.split(".")
    forged = json.loads(spg.unb64(payload)); forged["amt"] = 1
    bad = spg.b64(spg.canonical(forged)) + "." + sig
    r = client.post(f"/v1/payments/{pid}/card", json={"session_token": bad, "card_token": "tok_x"})
    assert r.status_code == 400


def test_illegal_state_change_refused():
    pid = create()
    with spg.closing(spg.db()) as c:
        p = spg.load(c, pid)
        try:
            spg.save(c, p, "settled")       # created -> settled skips the hold and capture
            assert False, "should have been refused"
        except spg.HTTPException as e:
            assert e.status_code == 409


def test_tampered_payment_row_refused():
    pid = create()
    client.post(f"/api/demo/tamper/payment/{pid}")
    assert client.get(f"/api/checkout/{pid}").status_code == 409
    assert client.get(f"/api/payments/{pid}").json()["integrity_ok"] is False


def test_paynow_callback_needs_bank_signature():
    pid = create()
    raw = json.dumps({"payment_ref": pid, "payer_account": "acct_cust_alice", "amount_cents": 1290}).encode()
    r = client.post("/v1/paynow/callback", content=raw, headers={"X-Bank-Signature": "00" * 32})
    assert r.status_code == 401


def test_paynow_qr_has_valid_checksum():
    pid = create()
    token = client.get(f"/api/checkout/{pid}").json()["session_token"]
    d = client.post(f"/v1/paynow/{pid}/qr", json={"session_token": token}).json()
    parsed = spg.emvqr.parse(d["qr_payload"])
    assert parsed["reference"] == pid and parsed["amount_cents"] == 1290
    assert d["qr_image"].startswith("data:image/svg+xml")


def test_audit_chain_detects_edit():
    create()
    with spg.closing(spg.db()) as c:
        assert spg.verify_chain(c)["ok"]
    client.post("/api/demo/tamper/audit")
    with spg.closing(spg.db()) as c:
        assert not spg.verify_chain(c)["ok"]


def test_receipt_verify_endpoint():
    receipt = {"payment_id": "pi_1", "amount_cents": 1290, "key_id": spg.SIGNING_KID}
    sig = spg.ed25519_sign(spg.SIGNING_KEY, spg.canonical(receipt))
    assert client.post("/v1/receipts/verify", json={"receipt": receipt, "signature": sig}).json()["valid"]
    receipt["amount_cents"] = 1
    assert not client.post("/v1/receipts/verify", json={"receipt": receipt, "signature": sig}).json()["valid"]
