"""CARD_TOKEN: the encrypted card number and its token (tech doc 6.10). It lives in the vault's own database
(data/vault.db), which spg-api cannot open.

A row holds the AES-256-GCM ciphertext, the nonce, the wrapped data key and its KEK version, never the number itself.
The `flow` column keeps the diagram arrows (Figure 11) that happened when the card was tokenised, so spg-api can add
them to the payment's step list once the payment exists."""
from __future__ import annotations

import json
import sqlite3
import time

from common import config
from common.errors import fail


class CardToken:
    @staticmethod
    def connect() -> sqlite3.Connection:
        c = sqlite3.connect(config.DATA / "vault.db", timeout=10)
        c.row_factory = sqlite3.Row
        return c

    @staticmethod
    def ensure_table() -> None:
        c = CardToken.connect()
        try:
            c.execute("""CREATE TABLE IF NOT EXISTS card_token (
                token TEXT PRIMARY KEY, last4 TEXT, brand TEXT, exp TEXT, fingerprint TEXT,
                ciphertext BLOB, nonce BLOB, wrapped_dek BLOB, kek_version TEXT, created_at REAL, used_for TEXT, flow TEXT)""")
            c.commit()
        finally:
            c.close()

    @staticmethod
    def create(c: sqlite3.Connection, token: str, last4: str, brand: str, exp: str, fingerprint: str, ciphertext: bytes,
               nonce: bytes, wrapped_dek: bytes, kek_version: str, flow: list) -> None:
        c.execute("INSERT INTO card_token VALUES (?,?,?,?,?,?,?,?,?,?,?,?)", (
            token, last4, brand, exp, fingerprint, ciphertext, nonce, wrapped_dek, kek_version, time.time(), None,
            json.dumps(flow)))

    @staticmethod
    def load(c: sqlite3.Connection, token: str) -> dict | None:
        row = c.execute("SELECT * FROM card_token WHERE token=?", (token,)).fetchone()
        return dict(row) if row else None

    @staticmethod
    def mark_used(c: sqlite3.Connection, token: str, payment_ref: str) -> dict:
        """One token pays for one payment: claim it for `payment_ref`. Returns the row; refuses an unknown token (404)
        and one that already belongs to another payment (409)."""
        c.execute("BEGIN IMMEDIATE")
        row = c.execute("SELECT * FROM card_token WHERE token=?", (token,)).fetchone()
        if not row:
            fail(404, "unknown_token", "unknown token")
        if row["used_for"] not in (None, payment_ref):
            fail(409, "token_in_use", "this card token already belongs to another payment")
        c.execute("UPDATE card_token SET used_for=? WHERE token=?", (payment_ref, token))
        return dict(row)

    @staticmethod
    def recent(c: sqlite3.Connection, limit: int = 10) -> list[dict]:
        return [dict(r) for r in c.execute(
            "SELECT token,last4,brand,ciphertext,nonce,wrapped_dek,kek_version FROM card_token "
            "ORDER BY created_at DESC LIMIT ?", (limit,)).fetchall()]

    @staticmethod
    def delete_all(c: sqlite3.Connection) -> None:
        c.execute("DELETE FROM card_token")
