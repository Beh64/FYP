"""Simulated Acquirer, fraud bands and the PayNow QR payload."""
import secrets
import time

import pytest
from fastapi.testclient import TestClient

from acquirer_sim import app as acquirer
from api import fraud
from common import acquirer_reply, config, emvqr

client = TestClient(acquirer.app)
H = {"X-Internal-Token": config.secret("internal_token").hex()}
PUB = config.public_key("acquirer_ecdsa_p256")


def call(path, body):
    nonce = secrets.token_hex(8)
    r = client.post(path, json={**body, "nonce": nonce}, headers=H)
    reply = acquirer_reply.verify(PUB, r.json(), nonce)
    assert reply is not None, "the acquirer's reply must be signed and echo our nonce"
    return reply


@pytest.fixture(autouse=True)
def fresh():
    client.post("/debug/reset", headers=H)


def auth(ref, pan="4242424242424242", amount=1290, exp="12/30", cvc="123", **extra):
    return call("/authorise", {"payment_ref": ref, "amount_cents": amount, "currency": "SGD", "pan": pan, "exp": exp,
                               "cvc": cvc, **extra})


def test_approves_and_signs_the_reply_with_an_auth_code():
    r = auth("ps_1")
    assert r["result"] == "approved" and len(r["auth_code"]) == 6 and r["payment_ref"] == "ps_1"


def test_the_same_payment_is_never_authorised_twice():
    first = auth("ps_1")
    again = auth("ps_1", amount=999)
    assert again["auth_code"] == first["auth_code"] and again["amount_cents"] == 1290 and again["repeat"]


def test_declines_and_card_checks():
    assert auth("ps_a", pan="4000000000000002")["reason"] == "do_not_honour"
    assert auth("ps_b", pan="4000000000009995")["reason"] == "insufficient_funds"
    assert auth("ps_c", exp="01/20")["reason"] == "expired_card"
    assert auth("ps_d", exp="13/30")["reason"] == "invalid_expiry"
    assert auth("ps_e", cvc="12")["reason"] == "invalid_cvc"
    assert auth("ps_f", pan="4111111111111111")["reason"] == "unknown_card"


def test_card_limit_declines_with_insufficient_funds():
    assert auth("ps_g", pan="5555555555554444", amount=5000)["result"] == "approved"
    assert auth("ps_h", pan="5555555555554444", amount=5001)["reason"] == "insufficient_funds"


def test_a_missing_cvc_is_a_stored_credential_authorisation():
    assert auth("ps_i", cvc=None)["result"] == "approved"


def test_status_gives_the_final_result_and_not_found_for_unknown_refs():
    auth("ps_j")
    assert call("/status", {"payment_ref": "ps_j"})["result"] == "approved"
    assert call("/status", {"payment_ref": "ps_never"})["result"] == "not_found"


def test_late_card_stores_its_answer_but_replies_after_the_timeout():
    start = time.time()
    r = auth("ps_late", pan="4000000000000119")
    assert time.time() - start >= config.ACQUIRER_TIMEOUT          # SPG would have given up by now
    assert r["result"] == "approved"
    assert call("/status", {"payment_ref": "ps_late"})["result"] == "approved"   # the worker can still find out


def test_refund_cannot_exceed_the_authorised_amount():
    auth("ps_k")
    assert call("/refund", {"payment_ref": "ps_k", "amount_cents": 800})["result"] == "refunded"
    assert call("/refund", {"payment_ref": "ps_k", "amount_cents": 800})["reason"] == "exceeds_authorised_amount"
    assert call("/refund", {"payment_ref": "ps_none", "amount_cents": 1})["reason"] == "invalid_refund"


def test_a_reply_with_the_wrong_nonce_or_a_changed_body_is_not_accepted():
    r = client.post("/authorise", headers=H, json={"payment_ref": "ps_l", "amount_cents": 1290, "currency": "SGD",
                                                  "pan": "4242424242424242", "exp": "12/30", "cvc": "123", "nonce": "n1"}).json()
    assert acquirer_reply.verify(PUB, r, "n1") is not None
    assert acquirer_reply.verify(PUB, r, "n2") is None              # replayed for another request
    r["reply"]["result"] = "declined"
    assert acquirer_reply.verify(PUB, r, "n1") is None              # changed after signing


def test_acquirer_needs_the_internal_token():
    assert client.post("/authorise", json={"payment_ref": "x", "amount_cents": 1, "currency": "SGD", "nonce": "n",
                                           "pan": "4242424242424242", "exp": "12/30"}).status_code == 401


def test_qr_scan_rejects_a_damaged_code_and_pay_needs_spg():
    p = emvqr.build(uen="T26LL0001A", amount_cents=1290, merchant_name="Demo", reference="ps_1.abc", expiry_yyyymmdd="20991231")
    assert client.post("/app/scan", json={"payload": p}).json()["amount_cents"] == 1290
    assert client.post("/app/scan", json={"payload": p.replace("12.90", "02.90")}).status_code == 400
    old = emvqr.build(uen="T26LL0001A", amount_cents=1290, merchant_name="Demo", reference="ps_1.abc", expiry_yyyymmdd="20200101")
    assert client.post("/app/scan", json={"payload": old}).status_code == 400


@pytest.mark.parametrize("amount,new_card,before,band,score", [
    (1290, True, 0, "ALLOW", 15), (14900, False, 0, "STEP_UP", 50), (14900, True, 0, "STEP_UP", 55),
    (34900, True, 0, "HOLD", 80), (34900, False, 0, "HOLD", 75), (90000, True, 0, "BLOCK", 100),
    (1290, False, 2, "ALLOW", 10),      # used twice so far: still normal
    (1290, False, 3, "STEP_UP", 40),    # "Card used 4 times in 10 minutes": velocity alone asks for a second factor
    (14900, False, 3, "HOLD", 80)])
def test_fraud_bands(amount, new_card, before, band, score):
    r = fraud.score(amount_cents=amount, card_uses_before=before, new_card=new_card)
    assert (r["band"], r["score"]) == (band, score)


def test_reasons_use_tech_doc_codes_and_plain_language_labels():
    r = fraud.score(amount_cents=34900, card_uses_before=3, new_card=True)
    assert [x["code"] for x in r["reasons"]] == ["BASE", "AMOUNT_OVER_300", "NEW_CARD", "VELOCITY_CARD_10M"]
    v = next(x for x in r["reasons"] if x["code"] == "VELOCITY_CARD_10M")
    assert v["points"] == 30 and v["label"] == "Card used 4 times in 10 minutes"
    assert all(x["label"] and not x["label"].isupper() for x in r["reasons"])


def test_qr_crc_known_vector_and_tamper():
    assert emvqr.crc16("123456789") == "29B1"     # CRC-16/CCITT-FALSE check value
    p = emvqr.build(uen="T26LL0001A", amount_cents=15369, merchant_name="Demo", reference="pi_1",
                    expiry_yyyymmdd="20261231")
    assert emvqr.parse(p)["amount_cents"] == 15369
    with pytest.raises(ValueError):
        emvqr.parse(p.replace("153.69", "053.69"))
