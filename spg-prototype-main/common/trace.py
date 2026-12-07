"""The step list: which arrows of the sequence diagrams (common/bce.py) really happened for a payment.

Each payment's outcome page lists these rows. A row is  fig, step, "SRC -> DST: text"  where the text comes from the
spec in common/bce.py, so what the page prints is what the diagram says. Code records an arrow at the place where the
method named in the spec runs:

    trace.record(c, payment_id, 12, 10)          inside a controller or entity method that has a connection
    trace.record_for_payment(pid, 10, 10)        inside a boundary method (a boundary never touches the database;
                                                 this helper opens its own connection and checks the payment exists)
    arrows = trace.Arrows(); arrows.add(10, 2)   when the payment does not exist yet (merchant authentication) or the
                                                 arrow ran in another process (the vault); flushed once the id is known

Rules: an arrow whose spec says seen=False, and every note, is never recorded. Each (figure, step) is recorded once per
subject (a payment id; for the sign-in figure the subject is "login:<email>"). The table stays
trace(id, payment_id, at, fig, step, line).
"""
from __future__ import annotations

import sqlite3
import time
from contextlib import closing

from common import bce, schema

_INDEX = {(fig, m.n): m for fig, msgs in bce.FIGURES.items() for m in msgs}


def message(fig: int, n: int) -> bce.Msg:
    """The spec message `n` of figure `fig`. A wrong number is a bug in the code, so it raises KeyError."""
    return _INDEX[(fig, n)]


def text(fig: int, n: int, **values) -> str:
    """'SRC -> DST: text' for arrow `n` of figure `fig`, with {placeholders} such as {score} and {band} filled in.

    Only the names passed are replaced, because the diagrams also contain literal braces ('GET /checkout/{session}')."""
    m = message(fig, n)
    body = m.text
    for key, value in values.items():
        body = body.replace("{" + key + "}", str(value))
    return f"{m.src} -> {m.dst}: {body}"


def entry(fig: int, n: int, **values) -> dict:
    return {"fig": fig, "step": n, "text": text(fig, n, **values)}


def is_recorded(fig: int, n: int) -> bool:
    """True when the spec says the prototype records this arrow."""
    m = message(fig, n)
    return m.seen and m.kind != "note"


def record(c: sqlite3.Connection, subject: str, fig: int, n: int, **values) -> None:
    """Record that arrow `n` of figure `fig` happened for `subject`. Once per subject; nothing for unseen arrows."""
    if not is_recorded(fig, n):
        return
    c.execute("INSERT INTO trace (payment_id, at, fig, step, line) SELECT ?,?,?,?,? WHERE NOT EXISTS "
              "(SELECT 1 FROM trace WHERE payment_id=? AND fig=? AND step=?)",
              (subject, time.time(), fig, n, text(fig, n, **values), subject, fig, n))


def record_for_payment(pid: str, fig: int, n: int, **values) -> None:
    """For boundary methods: record on a connection of its own, and only if the payment exists (so a request for a
    made-up id leaves no rows behind)."""
    if not is_recorded(fig, n):
        return
    with closing(schema.connect()) as c, c:
        if c.execute("SELECT 1 FROM payment WHERE id=?", (pid,)).fetchone():
            record(c, pid, fig, n, **values)


def note(c: sqlite3.Connection, subject: str, line: str) -> None:
    """A step the diagrams do not draw (a decline, a failure path): plain text, no figure number."""
    c.execute("INSERT INTO trace (payment_id, at, fig, step, line) VALUES (?,?,?,?,?)", (subject, time.time(), None, None, line))


def for_payment(c: sqlite3.Connection, pid: str) -> list[dict]:
    """The step list of a payment: arrows in figure and step order, then the plain-text notes."""
    rows = c.execute("SELECT fig, step, line FROM trace WHERE payment_id=? ORDER BY id", (pid,)).fetchall()
    drawn = sorted((r for r in rows if r["fig"] is not None), key=lambda r: (r["fig"], r["step"]))
    other = [r for r in rows if r["fig"] is None]
    return [{"fig": r["fig"], "step": r["step"], "text": r["line"]} for r in drawn + other]


def clear(c: sqlite3.Connection) -> None:
    c.execute("DELETE FROM trace")
    c.execute("DELETE FROM sqlite_sequence WHERE name='trace'")


class Arrows:
    """Arrows collected before they can be written: the payment does not exist yet, or they ran in another process."""

    def __init__(self, pairs=()):
        self._items: list[tuple[int, int, dict]] = [(int(f), int(n), {}) for f, n in pairs]

    def add(self, fig: int, n: int, **values) -> "Arrows":
        self._items.append((fig, n, values))
        return self

    def flush(self, c: sqlite3.Connection, subject: str) -> None:
        for fig, n, values in self._items:
            record(c, subject, fig, n, **values)

    def as_flow(self) -> list[list[int]]:
        """[[fig, step], ...]: the shape spg-vault reports in the `flow` list of /tokens/{token}/info."""
        return [[f, n] for f, n, _ in self._items if is_recorded(f, n)]

    def __len__(self) -> int:
        return len(self._items)
