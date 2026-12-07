"""RECEIPT: the signed receipt of a succeeded payment (tech doc 6.10). The signature is made by IntegrityController."""
from __future__ import annotations

import json
import sqlite3

from common import trace


class Receipt:
    @staticmethod
    def create(c: sqlite3.Connection, body: dict, signature: str, key_id: str,
               arrow: tuple[int, int] | None = None) -> None:
        c.execute("INSERT INTO receipt VALUES (?,?,?,?,?)",
                  (body["receipt_id"], body["payment_id"], json.dumps(body), signature, key_id))
        if arrow:
            trace.record(c, body["payment_id"], *arrow)

    @staticmethod
    def for_payment(c: sqlite3.Connection, pid: str) -> dict | None:
        r = c.execute("SELECT * FROM receipt WHERE payment_id=?", (pid,)).fetchone()
        return {"body": json.loads(r["body"]), "signature": r["signature"], "key_id": r["key_id"]} if r else None

    @staticmethod
    def get(c: sqlite3.Connection, rid: str) -> dict | None:
        r = c.execute("SELECT * FROM receipt WHERE id=?", (rid,)).fetchone()
        return {"body": json.loads(r["body"]), "signature": r["signature"], "key_id": r["key_id"]} if r else None

    @staticmethod
    def delete_all(c: sqlite3.Connection) -> None:
        c.execute("DELETE FROM receipt")
