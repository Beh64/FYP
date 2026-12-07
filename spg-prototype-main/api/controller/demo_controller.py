"""Demo support: the data behind the demo shop's orders table, the security panel, the tamper buttons and the dev inbox.

Not part of the sequence diagrams. It is a module of functions (no class) so the boundaries that serve these pages never
touch an entity or the database themselves."""
from __future__ import annotations

from contextlib import closing

import httpx

from api.controller.integrity_controller import IntegrityController
from api.controller.payment_controller import PaymentController
from common import config, mail_outbox, schema, trace
from common.entity.audit_event import AuditEvent
from common.entity.payment import Payment
from common.entity.receipt import Receipt
from common.entity.review_case import ReviewCase
from common.entity.risk_assessment import RiskAssessment
from common.entity.webhook_delivery import WebhookDelivery
from common.errors import fail

db = schema.connect


def orders() -> dict:
    """The demo merchant's 15 latest payments and what it has been paid in total."""
    with closing(db()) as c:
        rows = Payment.latest_of_merchant(c, config.DEMO_MERCHANT_ID, 15)
        return {"orders": [PaymentController.view(c, p) for p in rows],
                "paid_total_cents": Payment.paid_total(c, config.DEMO_MERCHANT_ID)}


def _internal_get(url: str):
    try:
        return httpx.get(url, headers={"X-Internal-Token": config.secret("internal_token").hex()}, timeout=5).json()
    except (httpx.HTTPError, ValueError):
        return None


def security_overview() -> dict:
    """What the security panel shows: payments with their checksum state, the audit chain, webhooks, and what the vault
    and the acquirer have stored."""
    with closing(db()) as c:
        payments = [{"id": p["id"], "amount_cents": p["amount_cents"], "state": p["state"], "method": p["method"],
                     "version": p["version"], "integrity_mac": p["integrity_mac"], "integrity_ok": Payment.mac_ok(p)}
                    for p in Payment.latest(c, 10)]
        chain = IntegrityController.verify_chain(c)
        events = AuditEvent.recent(c, 15)
        hooks = WebhookDelivery.recent(c, 8)
    return {"payments": payments, "audit": chain, "events": events, "webhooks": hooks,
            "vault": _internal_get(f"{config.VAULT_ORIGIN}/debug/rows") or [],
            "acquirer": _internal_get(f"{config.ACQUIRER_URL}/debug/auths") or []}


def tamper_payment(pid: str) -> dict:
    """Simulates an attacker editing the database directly (bypassing the app)."""
    with closing(db()) as c, c:
        Payment.tamper_amount(c, pid)
    return {"ok": True, "message": "Amount multiplied by 10 directly in the database"}


def tamper_audit() -> dict:
    with closing(db()) as c, c:
        seq = AuditEvent.tamper_first(c)
        if seq is None:
            fail(404, "not_found", "audit log is empty")
    return {"ok": True, "message": f"Audit entry {seq} edited directly in the database"}


def reset() -> dict:
    """Empty spg-api's tables, then ask the vault and the acquirer to empty theirs."""
    with closing(db()) as c, c:
        Payment.delete_all(c)
        RiskAssessment.delete_all(c)
        Receipt.delete_all(c)
        ReviewCase.delete_all(c)
        WebhookDelivery.delete_all(c)
        mail_outbox.clear(c)
        trace.clear(c)
        AuditEvent.delete_all(c)
    for url in (f"{config.VAULT_ORIGIN}/debug/reset", f"{config.ACQUIRER_URL}/debug/reset"):
        try:
            httpx.post(url, headers={"X-Internal-Token": config.secret("internal_token").hex()}, timeout=5)
        except httpx.HTTPError:
            pass
    return {"ok": True}


def dev_inbox() -> list[dict]:
    """Demo mode only: the emails the system sent (the TD's development mail catcher, Mailpit)."""
    with closing(db()) as c:
        return mail_outbox.recent(c, 20)
