"""REVIEW_CASE: a held (or blocked) payment waiting for, or closed by, a fraud analyst (tech doc 6.10)."""
from __future__ import annotations

import secrets
import sqlite3
import time

from common import trace


class ReviewCase:
    @staticmethod
    def create(c: sqlite3.Connection, pid: str, opened_for: str, arrow: tuple[int, int] | None = None) -> None:
        c.execute("INSERT INTO review_case VALUES (?,?,?,?,?,?,?,?)",
                  ("rv_" + secrets.token_hex(5), pid, None, None, None, opened_for, time.time(), None))
        if arrow:
            trace.record(c, pid, *arrow)

    @staticmethod
    def find_open(c: sqlite3.Connection, status: str, arrow: tuple[int, int] | None = None) -> list[dict]:
        """Cases with no decision whose payment is in `status`, largest amount first: {id, payment_id, opened_for}."""
        rows = c.execute("SELECT r.id AS id, r.payment_id AS payment_id, r.opened_for AS opened_for FROM review_case r "
                         "JOIN payment p ON p.id=r.payment_id WHERE r.decision IS NULL AND p.state=? "
                         "ORDER BY p.amount_cents DESC", (status,)).fetchall()
        out = [dict(r) for r in rows]
        if arrow:
            for r in out:
                trace.record(c, r["payment_id"], *arrow)
        return out

    @staticmethod
    def get(c: sqlite3.Connection, rid: str) -> dict | None:
        r = c.execute("SELECT * FROM review_case WHERE id=?", (rid,)).fetchone()
        return dict(r) if r else None

    @staticmethod
    def record_decision(c: sqlite3.Connection, case: dict, analyst: str, decision: str, reason: str,
                        arrow: tuple[int, int] | None = None) -> None:
        c.execute("UPDATE review_case SET analyst_id=?, decision=?, reason=?, decided_at=? WHERE id=?",
                  (analyst, decision, reason, time.time(), case["id"]))
        if arrow:
            trace.record(c, case["payment_id"], *arrow)

    @staticmethod
    def delete_all(c: sqlite3.Connection) -> None:
        c.execute("DELETE FROM review_case")
