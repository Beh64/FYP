"""Timestamps in the format the API and the receipts use (UTC, whole seconds)."""
from __future__ import annotations

import time
from datetime import datetime, timezone


def iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def now_iso() -> str:
    return iso(time.time())
