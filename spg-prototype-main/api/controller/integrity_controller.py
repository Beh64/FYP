"""IntegrityController: signs receipts (Ed25519) and keeps the hash-chained audit log (tech doc 6.11)."""
from __future__ import annotations

import sqlite3
import uuid
from contextlib import closing
from functools import lru_cache

from cryptography.hazmat.primitives import serialization

from common import config, schema, trace
from common.crypto import canonical, ed25519_sign, ed25519_verify
from common.entity.audit_event import AuditEvent
from common.entity.payment import Payment
from common.entity.receipt import Receipt
from common.errors import fail
from common.timefmt import now_iso


@lru_cache
def _signing_key():
    return config.private_key("receipt_ed25519")


@lru_cache
def _signing_pub():
    return config.public_key("receipt_ed25519")


def key_id() -> str:
    return config.key_ids()["receipt"]


class IntegrityController:
    @staticmethod
    def issue_receipt(c: sqlite3.Connection, p: dict, merchant_name: str, arrow: tuple[int, int] | None = None,
                      create_arrow: tuple[int, int] | None = None) -> dict:
        """issue_receipt(payment): the receipt body, signed with Ed25519 and stored. Figure 12 steps 22-23."""
        if arrow:
            trace.record(c, p["id"], *arrow)
        body = {"receipt_id": "rcpt_" + uuid.uuid4().hex[:12], "payment_id": p["id"], "merchant": merchant_name,
                "order_ref": p["order_ref"], "amount_cents": p["amount_cents"], "currency": p["currency"],
                "method": p["method"], "paid_with": Payment.card_label(p) if p["method"] == "card" else "PayNow",
                "authorisation": p["auth_code"], "paid_at": now_iso(), "key_id": key_id()}
        Receipt.create(c, body, ed25519_sign(_signing_key(), canonical(body)), key_id(), arrow=create_arrow)
        return body

    @staticmethod
    def verify_receipt(receipt: dict, signature: str) -> dict:
        """Check a pasted receipt and signature (the public verifier)."""
        if receipt.get("key_id") != key_id():
            return {"valid": False, "message": "Unknown signing key ID"}
        ok = ed25519_verify(_signing_pub(), canonical(receipt), signature)
        return {"valid": ok, "message": "Genuine SPG receipt (Ed25519 signature valid)" if ok
                else "NOT genuine: the receipt was changed or not signed by SPG"}

    @staticmethod
    def verify_receipt_by_id(rid: str) -> dict:
        """Public receipt verification by receipt id (tech doc 6.13)."""
        with closing(schema.connect()) as c:
            row = Receipt.get(c, rid)
        if not row:
            fail(404, "receipt_not_found", "receipt not found")
        ok = ed25519_verify(_signing_pub(), canonical(row["body"]), row["signature"])
        return {"receipt_id": rid, "valid": ok, "key_id": row["key_id"]}

    @staticmethod
    def signing_public_key() -> dict:
        """SPG's public key: merchants and customers use it to check receipts."""
        pem = _signing_pub().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        return {"key_id": key_id(), "alg": "Ed25519", "public_key_pem": pem.decode()}

    @staticmethod
    def verify_chain(c: sqlite3.Connection) -> dict:
        """{ok, entries, first_broken_seq} for the audit log."""
        return AuditEvent.verify_chain(c)
