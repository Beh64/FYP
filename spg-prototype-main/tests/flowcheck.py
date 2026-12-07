"""Helpers for the "flow fidelity" tests: what a real run of a sequence diagram must have recorded.

The expected list comes straight from the spec in common/bce.py: every message the prototype records (seen=True, not a
note), in step order, with its exact text "SRC -> DST: text". A message with a guard such as "[password wrong]" is
expected only when that guard is named in `guards`. A branch the diagram draws without a guard on each arrow (Figure 13
steps 22 and 23 after step 21) is left out with `skip`.
"""
from common import bce, trace

BAND = {"ALLOW": "Allow", "STEP_UP": "Step-up", "HOLD": "Hold", "BLOCK": "Block"}


def expected_steps(fig: int, guards: tuple = (), skip: tuple = (), only: tuple | None = None) -> list[int]:
    steps = []
    for m in bce.FIGURES[fig]:
        if not trace.is_recorded(fig, m.n) or m.n in skip or (only is not None and m.n not in only):
            continue
        if m.guard and m.guard not in guards:
            continue
        steps.append(m.n)
    return steps


def expected_lines(fig: int, guards: tuple = (), skip: tuple = (), only: tuple | None = None, **values) -> list[tuple]:
    return [(n, trace.text(fig, n, **values)) for n in expected_steps(fig, guards, skip, only)]


def recorded_lines(rows: list[dict], fig: int, at_least: int = 0) -> list[tuple]:
    """(step, text) of the rows a payment's step list holds for `fig`, in step order."""
    return sorted((t["step"], t["text"]) for t in rows if t["fig"] == fig and t["step"] >= at_least)


def score_values(risk: dict) -> dict:
    return {"score": risk["score"], "band": BAND[risk["band"]]}
