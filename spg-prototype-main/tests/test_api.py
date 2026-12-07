"""spg-api checks that do not need the vault, acquirer or worker running."""
import json
import re
import time
import uuid
from contextlib import closing

from fastapi.testclient import TestClient

import flowcheck
from api import app as spg
from api.controller.payment_controller import PaymentController
from common import config, emvqr, merchants, schema, trace
from common.crypto import b64, canonical, ecdsa_sign, ed25519_sign, unb64
from common.entity.audit_event import AuditEvent
from common.entity.payment import Payment
from common.entity.webhook_delivery import WebhookDelivery
from common.errors import ApiError

client = TestClient(spg.app)
SECRET = config.secret("merchant_secret")
INTERNAL = {"X-Internal-Token": config.secret("internal_token").hex()}
ORDER = {"amount_cents": 1290, "currency": "SGD", "order_reference": "T-1", "payment_methods": ["card", "paynow"]}


def signed_post(path, body, secret=SECRET, ts=None, idem=None):
    raw = json.dumps(body).encode()
    return client.post(path, content=raw, headers=merchants.signed_headers(secret, raw, idem=idem or str(uuid.uuid4()), ts=ts))


def create(amount=1290):
    r = signed_post("/v1/payment_sessions", {**ORDER, "amount_cents": amount})
    assert r.status_code == 201, r.text
    assert r.json()["state"] == "CREATED"
    return r.json()["id"]


def session_token(pid):
    html = client.get(f"/checkout/{pid}").text
    return json.loads(re.search(r"const S = (\{.*?\});", html).group(1))["session_token"]


def bank_sign(body: dict) -> tuple[bytes, dict]:
    raw = json.dumps(body, sort_keys=True).encode()
    key = config.private_key("acquirer_ecdsa_p256")
    return raw, {"Bank-Signature": ecdsa_sign(key, raw), "Content-Type": "application/json"}


def paynow_qr(pid):
    r = client.post(f"/checkout/{pid}/paynow", json={"session_token": session_token(pid)})
    assert r.status_code == 200, r.text
    return emvqr.parse(r.json()["qr_payload"])


def status(pid):
    return client.get(f"/checkout/{pid}/status").json()


# ------------------------------------------------------------------ Figure 10 steps 1-9: the merchant's request
def test_signed_request_accepted():
    r = signed_post("/v1/payment_sessions", ORDER)
    d = r.json()
    assert r.status_code == 201 and d["id"].startswith("ps_") and d["session_id"] == d["id"]
    assert d["checkout_url"].endswith(f"/checkout/{d['id']}")


def test_errors_use_one_format():
    r = signed_post("/v1/payment_sessions", ORDER, secret=b"x" * 32)
    e = r.json()["error"]
    assert r.status_code == 401 and e["code"] == "signature_invalid"
    assert e["message"] == "The request signature does not match." and e["request_id"].startswith("req_")
    assert client.get("/checkout/ps_nope/status").json()["error"]["code"] == "payment_not_found"


def test_old_timestamp_rejected():
    assert signed_post("/v1/payment_sessions", ORDER, ts=str(int(time.time()) - 3600)).status_code == 401


def test_body_changed_after_signing_rejected():
    raw = json.dumps(ORDER).encode()
    h = merchants.signed_headers(SECRET, raw, idem="x1")
    assert client.post("/v1/payment_sessions", content=raw.replace(b"1290", b"1"), headers=h).status_code == 401


def test_headers_are_the_tech_doc_names():
    raw = b"{}"
    h = merchants.signed_headers(SECRET, raw, idem="k")
    assert {"SPG-Key", "SPG-Timestamp", "SPG-Signature", "Idempotency-Key"} <= set(h)
    assert h["SPG-Timestamp"].isdigit()                  # Unix seconds


def test_unknown_api_key_and_missing_idempotency_key():
    raw = json.dumps(ORDER).encode()
    h = merchants.signed_headers(SECRET, raw, api_key="pk_nope", idem="k")
    assert client.post("/v1/payment_sessions", content=raw, headers=h).json()["error"]["code"] == "api_key_invalid"
    h = merchants.signed_headers(SECRET, raw)
    assert client.post("/v1/payment_sessions", content=raw, headers=h).json()["error"]["code"] == "idempotency_key_required"


def test_idempotency_returns_same_session():
    a = signed_post("/v1/payment_sessions", ORDER, idem="same-key").json()
    b = signed_post("/v1/payment_sessions", ORDER, idem="same-key").json()
    assert a["id"] == b["id"] and b.get("replayed")


def test_same_idempotency_key_with_a_different_request_is_a_conflict():
    assert signed_post("/v1/payment_sessions", ORDER, idem="conflict-key").status_code == 201
    r = signed_post("/v1/payment_sessions", {**ORDER, "amount_cents": 9999}, idem="conflict-key")
    assert r.status_code == 409 and r.json()["error"]["code"] == "idempotency_conflict"


def test_get_payment_needs_merchant_signature():
    pid = create()
    assert client.get(f"/v1/payments/{pid}").status_code == 401
    h = merchants.signed_headers(SECRET, b"")
    assert client.get(f"/v1/payments/{pid}", headers=h).json()["state"] == "CREATED"
    assert any(p["id"] == pid for p in client.get("/v1/payments", headers=h).json()["data"])


# ------------------------------------------------------------------ Figure 10 steps 10-14: the checkout page
def test_checkout_page_binds_the_amount_in_a_signed_token():
    pid = create(2500)
    html = client.get(f"/checkout/{pid}").text
    assert "{{SPG_SESSION}}" not in html
    data = json.loads(re.search(r"const S = (\{.*?\});", html).group(1))
    assert data["amount_cents"] == 2500 and data["session_token"].count(".") == 1
    rows = status(pid)["trace"]
    assert flowcheck.recorded_lines(rows, 10) == flowcheck.expected_lines(10)   # steps 1-3, 5-7 and 10-12 (see flow fidelity)


def test_session_token_cannot_change_amount():
    pid = create()
    token = session_token(pid)
    payload, sig = token.split(".")
    forged = json.loads(unb64(payload)); forged["amt"] = 1
    bad = b64(canonical(forged)) + "." + sig
    r = client.post(f"/checkout/{pid}/confirm", json={"session_token": bad, "card_token": "tok_x", "email": "a@b.co"})
    assert r.status_code == 400 and r.json()["error"]["code"] == "session_token_invalid"


# ------------------------------------------------------------------ Figure 5: the state machine
def test_illegal_state_change_refused():
    pid = create()
    with closing(schema.connect()) as c:
        p = Payment.load(c, pid)
        try:
            Payment.set_state(c, p, "SUCCEEDED")       # CREATED -> SUCCEEDED skips PROCESSING
            assert False, "should have been refused"
        except ApiError as e:
            assert e.status_code == 409 and e.detail["code"] == "illegal_state_change"


def test_state_machine_has_the_edges_of_figure_5_and_no_exit_from_final_states():
    figure_5 = [("CREATED", "EXPIRED"), ("CREATED", "PROCESSING"), ("CREATED", "REQUIRES_ACTION"), ("CREATED", "HELD"),
                ("CREATED", "BLOCKED"), ("REQUIRES_ACTION", "PROCESSING"), ("REQUIRES_ACTION", "BLOCKED"),
                ("HELD", "PROCESSING"), ("HELD", "BLOCKED"), ("PROCESSING", "SUCCEEDED"), ("PROCESSING", "FAILED"),
                ("PROCESSING", "UNKNOWN"), ("UNKNOWN", "SUCCEEDED"), ("UNKNOWN", "FAILED"), ("SUCCEEDED", "REFUNDED")]
    for a, b in figure_5:
        assert b in Payment.ALLOWED[a], (a, b)
    for final in ("FAILED", "BLOCKED", "EXPIRED", "REFUNDED"):
        assert not Payment.ALLOWED.get(final), final


def test_every_state_change_is_recorded_as_a_payment_event():
    pid = create()
    with closing(schema.connect()) as c, c:
        Payment.set_state(c, Payment.load(c, pid), "PROCESSING")
    with closing(schema.connect()) as c:
        rows = [(r["from_state"], r["to_state"]) for r in c.execute("SELECT * FROM payment_event WHERE payment_id=? ORDER BY id", (pid,))]
    assert rows == [(None, "CREATED"), ("CREATED", "PROCESSING")]


def test_tampered_payment_row_refused():
    pid = create()
    client.post(f"/api/demo/tamper/payment/{pid}")
    assert client.get(f"/checkout/{pid}").status_code == 409
    assert status(pid)["integrity_ok"] is False


def test_the_integrity_mac_covers_the_fields_the_tech_doc_lists():
    assert Payment.MAC_FIELDS == ("id", "merchant_id", "amount_cents", "currency", "state", "card_token", "version")


# ------------------------------------------------------------------ Figure 17: PayNow QR with a signed bank callback
def test_paynow_full_flow_from_choose_to_succeeded():
    pid = create()
    qr = paynow_qr(pid)
    assert qr["amount_cents"] == 1290 and qr["reference"].startswith(pid + ".")
    raw, h = bank_sign({"ref": qr["reference"], "amount_cents": 1290, "bank_txn_id": "btx_1"})
    r = client.post("/callbacks/paynow", content=raw, headers=h)
    assert r.status_code == 200 and r.json()["state"] == "SUCCEEDED"
    s = status(pid)
    assert s["receipt"]["paid_with"] == "PayNow" and s["auth_code"] == "btx_1"
    assert flowcheck.recorded_lines(s["trace"], 17) == flowcheck.expected_lines(17, **flowcheck.score_values(s["risk"]))
    assert (16, 1) in {(t["fig"], t["step"]) for t in s["trace"]}   # the webhook is queued; delivering it is spg-worker's
    with closing(schema.connect()) as c:
        job = c.execute("SELECT * FROM webhook_delivery WHERE payment_id=?", (pid,)).fetchone()
    assert job["event_type"] == "payment.succeeded" and job["state"] == "pending"


def test_paynow_callback_needs_the_banks_signature():
    pid = create()
    qr = paynow_qr(pid)
    raw = json.dumps({"ref": qr["reference"], "amount_cents": 1290, "bank_txn_id": "x"}).encode()
    r = client.post("/callbacks/paynow", content=raw, headers={"Bank-Signature": "AAAA"})
    assert r.status_code == 401 and r.json()["error"]["code"] == "callback_invalid"
    assert status(pid)["state"] == "CREATED"


def test_paynow_callback_for_an_already_paid_reference_is_ignored():
    pid = create()
    qr = paynow_qr(pid)
    raw, h = bank_sign({"ref": qr["reference"], "amount_cents": 1290, "bank_txn_id": "btx_1"})
    assert client.post("/callbacks/paynow", content=raw, headers=h).status_code == 200
    again = client.post("/callbacks/paynow", content=raw, headers=h)
    assert again.status_code == 409 and again.json()["error"]["code"] == "already_paid"
    with closing(schema.connect()) as c:
        assert c.execute("SELECT COUNT(*) FROM webhook_delivery WHERE payment_id=?", (pid,)).fetchone()[0] == 1
        assert "paynow.callback_rejected" in [r["action"] for r in c.execute("SELECT action FROM audit_event")]


def test_paynow_callback_rejects_wrong_amount_and_forged_reference():
    pid = create()
    qr = paynow_qr(pid)
    raw, h = bank_sign({"ref": qr["reference"], "amount_cents": 1, "bank_txn_id": "x"})
    assert client.post("/callbacks/paynow", content=raw, headers=h).json()["error"]["code"] == "amount_mismatch"
    raw, h = bank_sign({"ref": pid + ".000000000000", "amount_cents": 1290, "bank_txn_id": "x"})
    assert client.post("/callbacks/paynow", content=raw, headers=h).json()["error"]["code"] == "callback_invalid"
    assert status(pid)["state"] == "CREATED"


def test_paynow_callback_after_the_qr_expired_is_refused():
    pid = create()
    qr = paynow_qr(pid)
    with closing(schema.connect()) as c, c:
        c.execute("UPDATE payment SET qr_expires_at=? WHERE id=?", (time.time() - 60, pid))
    raw, h = bank_sign({"ref": qr["reference"], "amount_cents": 1290, "bank_txn_id": "x"})
    assert client.post("/callbacks/paynow", content=raw, headers=h).json()["error"]["code"] == "qr_expired"


def test_paynow_is_offered_only_when_the_fraud_band_is_allow():
    pid = create(34900)                                   # score 75: Hold
    r = client.post(f"/checkout/{pid}/paynow", json={"session_token": session_token(pid)})
    assert r.status_code == 409 and r.json()["error"]["code"] == "paynow_not_available"
    assert status(pid)["state"] == "CREATED"


def test_paynow_qr_has_a_valid_checksum_and_a_10_minute_expiry_field():
    pid = create()
    d = client.post(f"/checkout/{pid}/paynow", json={"session_token": session_token(pid)}).json()
    assert emvqr.parse(d["qr_payload"])["amount_cents"] == 1290 and d["qr_image"].startswith("data:image/svg+xml")
    assert 500 < time.mktime(time.strptime(d["expires_at"], "%Y-%m-%dT%H:%M:%SZ")) - time.mktime(time.gmtime()) <= 600


# ------------------------------------------------------------------ Figure 16: UNKNOWN is reconciled, never re-submitted
def _unknown_payment():
    pid = create()
    with closing(schema.connect()) as c, c:
        p = Payment.update(c, Payment.load(c, pid), method="paynow")
        p = Payment.set_state(c, p, "PROCESSING")
        PaymentController.mark_unknown(c, pid, "timeout")
    return pid


def test_reconcile_moves_unknown_to_succeeded_with_a_receipt():
    pid = _unknown_payment()
    assert status(pid)["state"] == "UNKNOWN"
    r = client.post(f"/internal/payments/{pid}/reconcile", headers=INTERNAL, json={"result": "approved", "auth_code": "AB12CD"})
    assert r.status_code == 200 and r.json()["state"] == "SUCCEEDED" and r.json()["receipt"]
    assert {(16, 16), (16, 17)} <= {(t["fig"], t["step"]) for t in status(pid)["trace"]}


def test_reconcile_moves_unknown_to_failed_when_the_acquirer_declined_or_has_no_record():
    for result in ("declined", "not_found"):
        pid = _unknown_payment()
        r = client.post(f"/internal/payments/{pid}/reconcile", headers=INTERNAL, json={"result": result, "reason": "do_not_honour"})
        assert r.json()["state"] == "FAILED"


def test_reconcile_is_internal_and_only_for_unknown_payments():
    pid = create()
    assert client.post(f"/internal/payments/{pid}/reconcile", json={"result": "approved"}).status_code == 401
    assert client.post(f"/internal/payments/{pid}/reconcile", headers=INTERNAL, json={"result": "approved"}).status_code == 409


# ------------------------------------------------------------------ sweeper
def test_sweeper_expires_an_unpaid_session_and_tells_the_merchant():
    pid = create()
    with closing(schema.connect()) as c, c:
        c.execute("UPDATE payment SET expires_at=? WHERE id=?", (time.time() - 1, pid))
    assert pid in PaymentController.sweep_once()
    assert status(pid)["state"] == "EXPIRED"
    with closing(schema.connect()) as c:
        assert c.execute("SELECT event_type FROM webhook_delivery WHERE payment_id=?", (pid,)).fetchone()[0] == "payment.expired"


def test_sweeper_turns_an_interrupted_processing_payment_into_unknown_not_a_retry():
    pid = create()
    with closing(schema.connect()) as c, c:
        p = Payment.set_state(c, Payment.load(c, pid), "PROCESSING")
        c.execute("UPDATE payment SET state_deadline=? WHERE id=?", (time.time() - 1, pid))
    assert pid in PaymentController.sweep_once()
    assert status(pid)["state"] == "UNKNOWN"


# ------------------------------------------------------------------ audit log and receipts
def test_audit_chain_detects_edit():
    create()
    with closing(schema.connect()) as c:
        assert AuditEvent.verify_chain(c)["ok"]
    client.post("/api/demo/tamper/audit")
    with closing(schema.connect()) as c:
        assert not AuditEvent.verify_chain(c)["ok"]


def test_receipt_verify_endpoints():
    receipt = {"payment_id": "ps_1", "amount_cents": 1290, "key_id": config.key_ids()["receipt"]}
    sig = ed25519_sign(config.private_key("receipt_ed25519"), canonical(receipt))
    assert client.post("/v1/receipts/verify", json={"receipt": receipt, "signature": sig}).json()["valid"]
    receipt["amount_cents"] = 1
    assert not client.post("/v1/receipts/verify", json={"receipt": receipt, "signature": sig}).json()["valid"]
    pid = create()
    qr = paynow_qr(pid)
    raw, h = bank_sign({"ref": qr["reference"], "amount_cents": 1290, "bank_txn_id": "btx_9"})
    rid = client.post("/callbacks/paynow", content=raw, headers=h).json()["receipt"]["receipt_id"]
    assert client.get(f"/v1/receipts/{rid}/verify").json() == {"receipt_id": rid, "valid": True, "key_id": config.key_ids()["receipt"]}


def test_every_link_on_the_verify_page_exists():
    html = (config.WEB / "verify.html").read_text()
    for href in re.findall(r'href="(/[^"]+)"', html):
        if href.startswith(("/static", "/docs")):
            continue
        assert client.get(href, follow_redirects=False).status_code in (200, 303), href


def test_the_outcome_text_comes_from_the_spec_in_bce():
    """Every recorded line is 'SRC -> DST: text' of the matching message of common/bce.py, placeholders filled in."""
    pid = create()
    qr = paynow_qr(pid)
    raw, h = bank_sign({"ref": qr["reference"], "amount_cents": 1290, "bank_txn_id": "btx_2"})
    client.post("/callbacks/paynow", content=raw, headers=h)
    s = status(pid)
    values = flowcheck.score_values(s["risk"])
    for t in s["trace"]:
        if t["fig"] is None:
            continue
        m = trace.message(t["fig"], t["step"])
        assert t["text"] == trace.text(t["fig"], t["step"], **values), t
        assert t["text"].startswith(f"{m.src} -> {m.dst}: ")


def test_trace_text_fills_only_the_placeholders_it_is_given():
    assert trace.text(12, 9, score=15, band="Allow") == "FraudController -> PaymentController: score 15 (Allow) + reasons"
    assert trace.text(13, 4, score=50) == "FraudController -> PaymentController: score 50 (Step-up) + reasons"
    assert "{session}" in trace.text(10, 10)            # braces in a diagram label are left alone
    assert trace.entry(10, 5) == {"fig": 10, "step": 5, "text": "MerchantApi -> PaymentController: create_session(merchant, order, idempotency key)"}


def test_a_webhook_with_no_200_is_retried_with_back_off_and_then_marked_failed():
    """Figure 16 steps 2 and 9: take the job, then schedule a retry (1 m, 5 m, 30 m, 2 h, 6 h) until they are used up."""
    pid = create()
    with closing(schema.connect()) as c, c:
        WebhookDelivery.create(c, Payment.load(c, pid), "payment.succeeded")
    with closing(schema.connect()) as c:
        job_id = c.execute("SELECT id FROM webhook_delivery WHERE payment_id=?", (pid,)).fetchone()[0]
    for attempt in range(len(config.WEBHOOK_BACKOFF)):
        with closing(schema.connect()) as c, c:
            job = WebhookDelivery.take_job(c, job_id)
            assert job and WebhookDelivery.schedule_retry(c, job, "500") is True
            row = c.execute("SELECT state, attempts, next_try_at FROM webhook_delivery WHERE id=?", (job["id"],)).fetchone()
            assert (row["state"], row["attempts"]) == ("pending", attempt + 1)
            assert round(row["next_try_at"] - time.time()) in (round(config.WEBHOOK_BACKOFF[attempt]), round(config.WEBHOOK_BACKOFF[attempt]) - 1)
    with closing(schema.connect()) as c, c:
        job = WebhookDelivery.take_job(c, job_id)
        assert WebhookDelivery.schedule_retry(c, job, "500") is False         # no retries left
        assert c.execute("SELECT state FROM webhook_delivery WHERE id=?", (job["id"],)).fetchone()[0] == "failed"
    assert {(16, 1), (16, 2), (16, 9)} <= {(t["fig"], t["step"]) for t in status(pid)["trace"]}


def test_a_request_for_an_unknown_payment_leaves_no_step_list_rows_behind():
    """Boundaries record their arrows only for payments that exist, so made-up ids cannot fill the database."""
    for method, path in (("GET", "/checkout/ps_nobody"), ("GET", "/checkout/ps_nobody/outcome"),
                         ("POST", "/checkout/ps_nobody/confirm"), ("POST", "/checkout/ps_nobody/verify"),
                         ("POST", "/checkout/ps_nobody/paynow")):
        client.request(method, path, json={"session_token": "x", "card_token": "x", "email": "a@b.co", "code": "1"} if method == "POST" else None)
    with closing(schema.connect()) as c:
        assert c.execute("SELECT COUNT(*) FROM trace WHERE payment_id='ps_nobody'").fetchone()[0] == 0
