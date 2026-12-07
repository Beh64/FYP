"""Prints the two tables the README shows, from common/bce.py and the code itself:

  1. Lifeline -> kind -> file -> class
  2. Figure -> message number -> Class.method -> file:line, for every sequence diagram (Figures 10 to 17)

The line of a method is found by reading the source with `ast`, so it is never typed by hand.

  python scripts/bce_report.py            print the tables
  python scripts/bce_report.py --write    put them into README.md between <!-- BCE:BEGIN --> and <!-- BCE:END -->
"""
from __future__ import annotations

import ast
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from common import bce  # noqa: E402

BEGIN, END = "<!-- BCE:BEGIN -->", "<!-- BCE:END -->"


def class_name(lifeline: str) -> str:
    return lifeline.replace(" ", "")


def method_lines(path: Path) -> dict[tuple[str, str], int]:
    """(class, method) -> line of its `def`, read from the source."""
    found = {}
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.ClassDef):
            for f in node.body:
                if isinstance(f, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    found[(node.name, f.name)] = f.lineno
    return found


def class_line(path: Path, name: str) -> int | None:
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.ClassDef) and node.name == name:
            return node.lineno
    return None


# Where the actors that are part of this repository live. (bce.LIFELINES still says api/app.py for the demo shop, which
# was moved out of app.py into its own boundary module.)
ACTOR_FILES = {"Merchant Server": "`api/boundary/demo_shop.py` (the demo shop stands in for it)",
               "Simulated Acquirer": "`acquirer_sim/app.py`"}


def lifeline_table() -> list[str]:
    rows = ["| Lifeline | Kind | File | Class |", "|---|---|---|---|"]
    for name, (kind, file, _) in bce.LIFELINES.items():
        if kind == bce.ACTOR:
            rows.append(f"| {name} | actor | {ACTOR_FILES.get(name, 'outside SPG')} | none: an actor is not a class of SPG |")
        else:
            rows.append(f"| {name} | {kind} | `{file}` | `{class_name(name)}` (line {class_line(ROOT / file, class_name(name))}) |")
    return rows


def figure_tables() -> list[str]:
    out: list[str] = []
    lines: dict[Path, dict] = {}
    for fig, msgs in bce.FIGURES.items():
        out += ["", f"**Figure {fig}: {bce.TITLES[fig]}**", "",
                "| # | Arrow (source -> target: text) | Class.method | File:line | In the step list |", "|---|---|---|---|---|"]
        for m in msgs:
            if m.method:
                cls, meth = m.method.split(".")
                lifeline = next(k for k in bce.LIFELINES if class_name(k) == cls)
                path = ROOT / bce.LIFELINES[lifeline][1]
                table = lines.setdefault(path, method_lines(path))
                call, where = f"`{m.method}`", f"`{path.relative_to(ROOT)}:{table[(cls, meth)]}`"
            else:
                call = "-"
                where = ("note" if m.kind == "note" else "a reply to the arrow before it" if m.kind == "return" else
                         "outside SPG: recorded by the caller" if m.seen else "not recorded (the browser or an outside party)")
            guard = f" {m.guard}" if m.guard else ""
            recorded = "yes" if (m.seen and m.kind != "note") else "no"
            out.append(f"| {m.n} | {m.src} -> {m.dst}: {m.text}{guard} | {call} | {where} | {recorded} |")
    return out


def render() -> str:
    parts = ["#### Lifeline -> kind -> file -> class", "", *lifeline_table(), "",
             "#### Figure -> where in the code each arrow runs", *figure_tables()]
    return "\n".join(parts).rstrip() + "\n"


def main() -> None:
    text = render()
    if "--write" not in sys.argv:
        print(text)
        return
    readme = ROOT / "README.md"
    body = readme.read_text(encoding="utf-8")
    head, rest = body.split(BEGIN)
    _, tail = rest.split(END)
    readme.write_text(f"{head}{BEGIN}\n\n{text}\n{END}{tail}", encoding="utf-8")
    print("README.md updated")


if __name__ == "__main__":
    main()
