"""Simulated Bank ledger, fraud bands and the PayNow QR payload."""
import secrets

import pytest
from fastapi.testclient import TestClient

from api import fraud
from bank_sim import app as bank
from common import bank_reply, config, emvqr

client = TestClient(bank.app)
H = {"X-Internal-Token": config.secret("internal_token").hex()}
PUB = config.public_key("bank_ecdsa_p256")


def call(path, body):
    nonce = secrets.token_hex(8)
    r = client.post(path, json={**body, "nonce": nonce}, headers=H)
    reply = bank_reply.verify(PUB, r.json(), nonce)
    assert reply is not None, "bank reply must be signed and echo our nonce"
    return reply


def balances():
    return {a["id"]: a for a in client.get("/accounts", headers=H).json()}


@pytest.fixture(autouse=True)
def fresh_bank():
    client.post("/debug/reset", headers=H)


def hold(amount, **instrument):
    return call("/authorise", {"payment_ref": "pi_t", "amount_cents": amount, "currency": "SGD", **instrument})


def test_hold_reserves_without_moving_money():
    r = hold(1000, account_id="acct_cust_alice")
    assert r["result"] == "authorised"
    a = balances()["acct_cust_alice"]
    assert a["balance_cents"] == 500_000 and a["reserved_cents"] == 1000 and a["available_cents"] == 499_000


def test_capture_is_balanced_double_entry():
    h = hold(1000, account_id="acct_cust_alice")
    c = call("/capture", {"hold_id": h["hold_id"], "merchant_account": config.DEMO_MERCHANT_ACCOUNT})
    assert c["result"] == "captured"
    b = balances()
    assert b["acct_cust_alice"]["balance_cents"] == 499_000 and b["acct_cust_alice"]["reserved_cents"] == 0
    assert b[config.DEMO_MERCHANT_ACCOUNT]["balance_cents"] == 1000
    assert client.get("/ledger", headers=H).json()["check"]["ok"]


def test_release_frees_funds():
    h = hold(1000, account_id="acct_cust_alice")
    assert call("/release", {"hold_id": h["hold_id"]})["result"] == "released"
    assert balances()["acct_cust_alice"]["available_cents"] == 500_000


def test_cannot_capture_twice():
    h = hold(1000, account_id="acct_cust_alice")
    call("/capture", {"hold_id": h["hold_id"], "merchant_account": config.DEMO_MERCHANT_ACCOUNT})
    again = call("/capture", {"hold_id": h["hold_id"], "merchant_account": config.DEMO_MERCHANT_ACCOUNT})
    assert again["result"] == "error"


def test_insufficient_funds_declined():
    assert hold(10_000, account_id="acct_cust_bob")["reason"] == "insufficient_funds"


def test_card_checks():
    assert hold(100, pan="4242424242424242", exp="12/30", cvc="123")["result"] == "authorised"
    assert hold(100, pan="4000000000000002", exp="12/30", cvc="123")["reason"] == "do_not_honour"
    assert hold(100, pan="4242424242424242", exp="01/20", cvc="123")["reason"] == "expired_card"


def test_refund_reverses_and_cannot_exceed():
    h = hold(1000, account_id="acct_cust_alice")
    c = call("/capture", {"hold_id": h["hold_id"], "merchant_account": config.DEMO_MERCHANT_ACCOUNT})
    assert call("/refund", {"capture_txn": c["ledger_txn"], "amount_cents": 600})["result"] == "refunded"
    assert call("/refund", {"capture_txn": c["ledger_txn"], "amount_cents": 600})["reason"] == "exceeds_captured_amount"
    b = balances()
    assert b["acct_cust_alice"]["balance_cents"] == 499_600 and b[config.DEMO_MERCHANT_ACCOUNT]["balance_cents"] == 400


def test_ledger_check_detects_direct_edit():
    client.post("/debug/tamper", headers=H)
    assert not client.get("/ledger", headers=H).json()["check"]["ok"]


def test_bank_needs_internal_token():
    assert client.post("/authorise", json={"payment_ref": "x", "amount_cents": 1, "currency": "SGD",
                                           "nonce": "n"}).status_code == 401


@pytest.mark.parametrize("amount,first,recent,band", [
    (1290, True, 0, "allow"), (14900, True, 0, "stepup"), (14900, False, 0, "stepup"),
    (34900, True, 0, "hold"), (90000, True, 0, "block"),
    (1290, False, 3, "allow"),      # three earlier attempts is still normal
    (1290, False, 4, "stepup"),     # the fourth earlier attempt: velocity alone now asks for a second factor
    (14900, False, 4, "hold")])
def test_fraud_bands(amount, first, recent, band):
    assert fraud.score(amount, recent, first)["band"] == band


def test_every_reason_has_a_plain_language_label():
    r = fraud.score(34900, 4, True)
    assert {x["factor"] for x in r["reasons"]} == {"base", "amount_high", "new_payer", "velocity_account_high"}
    assert all(x["label"] and not x["label"].startswith(("amount_", "velocity_")) for x in r["reasons"])
    assert "4 other payment attempts" in next(x["label"] for x in r["reasons"] if x["factor"] == "velocity_account_high")


def test_qr_crc_known_vector_and_tamper():
    assert emvqr.crc16("123456789") == "29B1"     # CRC-16/CCITT-FALSE check value
    p = emvqr.build(uen="T26LL0001A", amount_cents=15369, merchant_name="Demo", reference="pi_1",
                    expiry_yyyymmdd="20261231")
    assert emvqr.parse(p)["amount_cents"] == 15369
    with pytest.raises(ValueError):
        emvqr.parse(p.replace("153.69", "053.69"))
