"""AUDIT_EVENT: one link in the SHA-256 hash chain (tech doc 6.10).

Each event stores the hash of the one before it, so changing or removing an old event breaks every hash after it.
"""
from __future__ import annotations

import json
import sqlite3
import time

from common import trace
from common.crypto import canonical, sha256_hex

GENESIS = "0" * 64


class AuditEvent:
    GENESIS = GENESIS

    @staticmethod
    def hash_of(prev_hash: str, at: float, actor: str, action: str, data: dict) -> str:
        return sha256_hex(prev_hash.encode() + canonical({"at": at, "actor": actor, "action": action, "data": data}))

    @staticmethod
    def append(c: sqlite3.Connection, actor: str, action: str, data: dict,
               arrow: tuple[int, int] | None = None, subject: str | None = None) -> None:
        """append event, hash = SHA-256(prev_hash + event). `arrow` is the diagram arrow this call is; it is recorded
        for `subject` (default: the payment_id in `data`)."""
        if not c.in_transaction:
            c.execute("BEGIN IMMEDIATE")   # take the write lock BEFORE reading the last hash, or two writers fork the chain
        last = c.execute("SELECT hash FROM audit_event ORDER BY seq DESC LIMIT 1").fetchone()
        prev = last["hash"] if last else GENESIS
        at = round(time.time(), 3)
        c.execute("INSERT INTO audit_event (at,actor,action,data,prev_hash,hash) VALUES (?,?,?,?,?,?)",
                  (at, actor, action, json.dumps(data, sort_keys=True), prev, AuditEvent.hash_of(prev, at, actor, action, data)))
        if arrow and (subject or data.get("payment_id")):
            trace.record(c, subject or data["payment_id"], *arrow)

    @staticmethod
    def verify_chain(c: sqlite3.Connection) -> dict:
        prev = GENESIS
        rows = c.execute("SELECT * FROM audit_event ORDER BY seq").fetchall()
        for r in rows:
            if r["prev_hash"] != prev or r["hash"] != AuditEvent.hash_of(prev, r["at"], r["actor"], r["action"], json.loads(r["data"])):
                return {"ok": False, "entries": len(rows), "first_broken_seq": r["seq"]}
            prev = r["hash"]
        return {"ok": True, "entries": len(rows), "first_broken_seq": None}

    @staticmethod
    def recent(c: sqlite3.Connection, limit: int = 15) -> list[dict]:
        return [dict(r) for r in c.execute("SELECT * FROM audit_event ORDER BY seq DESC LIMIT ?", (limit,)).fetchall()]

    @staticmethod
    def tamper_first(c: sqlite3.Connection) -> int | None:
        """Demo only: edit the first entry directly in the database (what an attacker with database access could do)."""
        row = c.execute("SELECT seq, data FROM audit_event ORDER BY seq LIMIT 1").fetchone()
        if not row:
            return None
        data = json.loads(row["data"])
        data["amount_cents"] = 1
        c.execute("UPDATE audit_event SET data=? WHERE seq=?", (json.dumps(data, sort_keys=True), row["seq"]))
        return row["seq"]

    @staticmethod
    def delete_all(c: sqlite3.Connection) -> None:
        c.execute("DELETE FROM audit_event")
        c.execute("DELETE FROM sqlite_sequence WHERE name='audit_event'")
