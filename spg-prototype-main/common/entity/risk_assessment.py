"""RISK_ASSESSMENT: the fraud score, its band and the reasons that produced it (tech doc 6.10, 6.12)."""
from __future__ import annotations

import json
import sqlite3

from common import trace


class RiskAssessment:
    @staticmethod
    def create(c: sqlite3.Connection, pid: str, risk: dict, arrow: tuple[int, int] | None = None) -> None:
        c.execute("INSERT INTO risk_assessment (payment_id, score, band, reasons, model_version) VALUES (?,?,?,?,?)",
                  (pid, risk["score"], risk["band"], json.dumps(risk["reasons"]), risk["model_version"]))
        if arrow:
            trace.record(c, pid, *arrow)

    @staticmethod
    def latest(c: sqlite3.Connection, pid: str, arrow: tuple[int, int] | None = None) -> dict | None:
        """The newest assessment of a payment as {score, band, reasons, model_version}, or None."""
        r = c.execute("SELECT * FROM risk_assessment WHERE payment_id=? ORDER BY id DESC LIMIT 1", (pid,)).fetchone()
        if arrow:
            trace.record(c, pid, *arrow)
        return {"score": r["score"], "band": r["band"], "reasons": json.loads(r["reasons"]),
                "model_version": r["model_version"]} if r else None

    @staticmethod
    def delete_all(c: sqlite3.Connection) -> None:
        c.execute("DELETE FROM risk_assessment")
        c.execute("DELETE FROM sqlite_sequence WHERE name='risk_assessment'")
