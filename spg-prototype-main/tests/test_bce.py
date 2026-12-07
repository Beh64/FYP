"""The code follows the Boundary / Control / Entity model of common/bce.py, with the names and layers of the sequence diagrams.

A lecturer's questions, as tests:
  where is the controller for this lifeline, and is it called the same?     -> classes exist under the lifeline's name
  does this arrow of the diagram exist in the code?                          -> every "Class.method" of every figure
  does a boundary talk to the database?  does an entity call a controller?   -> the layering rules, read from the imports
  is there a class in the code that the diagrams do not show?                -> no unnamed extras
"""
import ast
import importlib
import importlib.util
import re
from pathlib import Path

import pytest

from common import bce

ROOT = Path(__file__).resolve().parent.parent
LAYERS = {"boundary": bce.BOUNDARY, "controller": bce.CONTROL, "entity": bce.ENTITY}
GATEWAYS = {"acquirer_gateway", "webhook_gateway", "email_gateway"}
SQL_START = re.compile(r"^\s*(SELECT|INSERT|UPDATE|DELETE)\b", re.IGNORECASE)


def class_name(lifeline: str) -> str:
    return lifeline.replace(" ", "")


def code_lifelines() -> dict:
    return {name: spec for name, spec in bce.LIFELINES.items() if spec[0] != bce.ACTOR}


def parse(path: Path) -> ast.Module:
    return ast.parse(path.read_text(encoding="utf-8"), filename=str(path))


def layer_files(layer: str) -> list[Path]:
    """Every module in a folder named boundary / controller / entity anywhere in the prototype (not the tests)."""
    return sorted(p for p in ROOT.rglob(f"{layer}/*.py")
                  if p.name != "__init__.py" and not {"tests", ".venv", "venv", "scripts"} & set(p.relative_to(ROOT).parts))


def imported_modules(tree: ast.Module) -> set[str]:
    """Dotted names a module imports, including each name of `from package import name` as package.name."""
    out = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            out |= {a.name for a in node.names}
        elif isinstance(node, ast.ImportFrom):
            base = ("." * node.level) + (node.module or "")
            out.add(base)
            out |= {f"{base}.{a.name}" for a in node.names}
    return out


def segments(dotted: str) -> list[str]:
    return [s for s in dotted.split(".") if s]


def module_of(path: Path):
    return importlib.import_module(".".join(path.relative_to(ROOT).with_suffix("").parts))


# ---------------------------------------------------------------------------------------------------- a. the model
def test_a_the_model_itself_is_consistent():
    assert bce.validate() == [], "common/bce.py breaks its own rules:\n" + "\n".join(bce.validate())


def test_a_every_method_belongs_to_the_lifeline_the_arrow_points_at():
    wrong = [f"Figure {fig} step {m.n}: {m.method} on an arrow that ends at {m.dst}"
             for fig, msgs in bce.FIGURES.items() for m in msgs if m.method and m.method.split(".")[0] != class_name(m.dst)]
    assert not wrong, "the method's class is not the arrow's target:\n" + "\n".join(wrong)


# ---------------------------------------------------------------------------------------------------- b. the classes exist
@pytest.mark.parametrize("lifeline", sorted(code_lifelines()))
def test_b_the_lifeline_has_a_class_of_exactly_that_name_in_the_named_file(lifeline):
    kind, file, _ = bce.LIFELINES[lifeline]
    path = ROOT / file
    assert path.is_file(), f"{lifeline} ({kind}): the file {file} named in LIFELINES does not exist"
    classes = {n.name for n in ast.walk(parse(path)) if isinstance(n, ast.ClassDef)}
    assert class_name(lifeline) in classes, (
        f"{lifeline} ({kind}): {file} has no class named {class_name(lifeline)} (it has {sorted(classes) or 'no classes'})")


@pytest.mark.parametrize("lifeline", sorted(code_lifelines()))
def test_b_the_class_sits_in_the_folder_of_its_kind(lifeline):
    kind, file, _ = bce.LIFELINES[lifeline]
    folder = Path(file).parent.name
    assert LAYERS.get(folder) == kind, f"{lifeline} is a {kind} but {file} is in a folder called '{folder}'"


def test_b_actors_are_not_classes_of_spg():
    names = {n for f in ("boundary", "controller", "entity") for p in layer_files(f)
             for n in (c.name for c in ast.walk(parse(p)) if isinstance(c, ast.ClassDef))}
    for name, (kind, _, _) in bce.LIFELINES.items():
        if kind == bce.ACTOR:
            assert class_name(name) not in names, f"{name} is an actor outside SPG, so it must not be a class"


# ---------------------------------------------------------------------------------------------------- c. the arrows exist
def all_methods() -> list[tuple[int, int, str]]:
    return sorted({(fig, m.n, m.method) for fig, msgs in bce.FIGURES.items() for m in msgs if m.method})


@pytest.mark.parametrize("fig,n,method", all_methods(), ids=[f"fig{f}-{n}-{m}" for f, n, m in all_methods()])
def test_c_the_method_named_on_the_arrow_is_a_real_callable_on_that_class(fig, n, method):
    cls_name, meth = method.split(".")
    lifeline = next(k for k in bce.LIFELINES if class_name(k) == cls_name)
    path = ROOT / bce.LIFELINES[lifeline][1]
    cls = getattr(module_of(path), cls_name)
    attr = getattr(cls, meth, None)
    assert callable(attr), f"Figure {fig} step {n}: {cls_name} has no callable '{meth}' ({path.relative_to(ROOT)})"
    node = next(f for c in ast.walk(parse(path)) if isinstance(c, ast.ClassDef) and c.name == cls_name
                for f in c.body if isinstance(f, (ast.FunctionDef, ast.AsyncFunctionDef)) and f.name == meth)
    body = [s for s in node.body if not (isinstance(s, ast.Expr) and isinstance(getattr(s, "value", None), ast.Constant))]
    is_stub = (not body or all(isinstance(s, ast.Pass) for s in body)
               or (len(body) == 1 and isinstance(body[0], ast.Raise) and "NotImplemented" in ast.dump(body[0])))
    assert not is_stub, f"Figure {fig} step {n}: {method} is a stub"


def all_attribute_uses() -> set[str]:
    """Every `.name` used anywhere in the code (calls, route registrations, references), outside the tests."""
    names = set()
    for path in ROOT.rglob("*.py"):
        parts = set(path.relative_to(ROOT).parts)
        if parts & {"tests", ".venv", "venv", "scripts"}:
            continue
        names |= {n.attr for n in ast.walk(parse(path)) if isinstance(n, ast.Attribute)}
    return names


def test_c_every_method_on_an_arrow_is_actually_used_by_the_running_code():
    used = all_attribute_uses()
    unused = [f"Figure {fig} step {n}: {m}" for fig, n, m in all_methods() if m.split(".")[1] not in used]
    assert not unused, "defined but never called or registered anywhere:\n" + "\n".join(unused)


# ---------------------------------------------------------------------------------------------------- d. the layers
@pytest.mark.parametrize("path", layer_files("boundary"), ids=lambda p: str(p.relative_to(ROOT)))
def test_d_a_boundary_never_touches_the_database_or_an_entity(path):
    tree = parse(path)
    rel = path.relative_to(ROOT)
    imports = imported_modules(tree)
    assert not any(segments(i)[:1] == ["sqlite3"] for i in imports), f"{rel} imports sqlite3: a boundary has no database"
    entities = [i for i in imports if "entity" in segments(i)]
    assert not entities, f"{rel} imports an entity ({entities}): a boundary talks to controllers"
    sql = [n.value for n in ast.walk(tree) if isinstance(n, ast.Constant) and isinstance(n.value, str) and SQL_START.match(n.value)]
    assert not sql, f"{rel} contains SQL: {sql[:2]}"
    runs = [n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute) and n.attr in ("execute", "executescript", "executemany")]
    assert not runs, f"{rel} executes SQL ({runs})"


@pytest.mark.parametrize("path", layer_files("entity"), ids=lambda p: str(p.relative_to(ROOT)))
def test_d_an_entity_never_calls_a_controller_or_a_boundary(path):
    bad = [i for i in imported_modules(parse(path)) if {"controller", "boundary"} & set(segments(i))]
    assert not bad, f"{path.relative_to(ROOT)} imports {bad}: an entity never calls a controller or a boundary"


@pytest.mark.parametrize("path", layer_files("controller"), ids=lambda p: str(p.relative_to(ROOT)))
def test_d_a_controller_knows_nothing_of_http_and_reaches_boundaries_only_through_gateways(path):
    imports = imported_modules(parse(path))
    web = [i for i in imports if segments(i)[:1] and segments(i)[0] in ("fastapi", "starlette")]
    assert not web, f"{path.relative_to(ROOT)} imports {web}: a controller does not know HTTP (it raises common.errors.fail)"
    through_boundaries = [i for i in imports if "boundary" in segments(i) and segments(i)[-1] != "boundary"]
    not_gateways = sorted(i for i in through_boundaries if not set(segments(i)) & GATEWAYS)
    assert not not_gateways, f"{path.relative_to(ROOT)} imports a boundary that is not a gateway: {not_gateways}"


@pytest.mark.parametrize("path", layer_files("controller"), ids=lambda p: str(p.relative_to(ROOT)))
def test_d_a_controller_runs_no_sql_because_the_entities_own_it(path):
    tree = parse(path)
    sql = [n.value for n in ast.walk(tree) if isinstance(n, ast.Constant) and isinstance(n.value, str) and SQL_START.match(n.value)]
    runs = [n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute) and n.attr in ("execute", "executescript", "executemany")]
    assert not sql and not runs, f"{path.relative_to(ROOT)} runs SQL ({runs or sql[:1]}): move it into an entity method"


def test_d_the_three_gateways_touch_no_entity_and_are_the_only_boundaries_controllers_may_call():
    gateway_files = {Path(bce.LIFELINES[g][1]).stem for g in ("AcquirerGateway", "WebhookGateway", "EmailGateway")}
    assert gateway_files == GATEWAYS


def test_d_api_app_is_wiring_only():
    """api/app.py creates the app, the sweeper, headers, error handlers and static pages; no SQL, no entities."""
    tree = parse(ROOT / "api" / "app.py")
    imports = imported_modules(tree)
    assert not any(segments(i)[:1] == ["sqlite3"] or "entity" in segments(i) for i in imports)
    assert not [n for n in ast.walk(tree) if isinstance(n, ast.Constant) and isinstance(n.value, str) and SQL_START.match(n.value)]
    assert len((ROOT / "api" / "app.py").read_text().splitlines()) < 200


# ---------------------------------------------------------------------------------------------------- e. no unnamed extras
def test_e_every_class_in_a_boundary_controller_or_entity_folder_is_in_lifelines():
    by_name = {class_name(k): (k, v) for k, v in bce.LIFELINES.items()}
    extras = []
    for layer in LAYERS:
        for path in layer_files(layer):
            for node in ast.walk(parse(path)):
                if not isinstance(node, ast.ClassDef):
                    continue
                name = node.name
                if name.startswith("_") or name.endswith(("In", "Out")):
                    continue                            # private helpers and request / response models
                rel = str(path.relative_to(ROOT))
                if name not in by_name:
                    extras.append(f"{rel}: class {name} is not a lifeline in common/bce.py")
                elif by_name[name][1][1] != rel:
                    extras.append(f"{rel}: class {name} is in the wrong file (LIFELINES says {by_name[name][1][1]})")
    assert not extras, "\n".join(extras)


def test_e_request_and_response_models_are_pydantic_models():
    """The *In / *Out exemption is for pydantic models only, not a way to hide a class."""
    loose = []
    for layer in LAYERS:
        for path in layer_files(layer):
            for node in ast.walk(parse(path)):
                if isinstance(node, ast.ClassDef) and node.name.endswith(("In", "Out")) and not node.name.startswith("_"):
                    if not any(isinstance(b, ast.Name) and b.id == "BaseModel" for b in node.bases):
                        loose.append(f"{path.relative_to(ROOT)}: {node.name}")
    assert not loose, f"classes named *In/*Out that are not pydantic models: {loose}"


# ---------------------------------------------------------------------------------------------------- the old step list is gone
def test_the_old_flows_module_is_gone_and_nothing_imports_it():
    assert not (ROOT / "common" / "flows.py").exists()
    users = [str(p.relative_to(ROOT)) for p in ROOT.rglob("*.py")
             if not {"tests", ".venv", "venv"} & set(p.relative_to(ROOT).parts)
             and any(i.split(".")[-1] == "flows" for i in imported_modules(parse(p)))]
    assert not users, f"still import common.flows: {users}"


def test_every_page_names_its_boundary_in_a_comment_on_its_first_line():
    pages = sorted((ROOT / "web").glob("*.html"))
    assert pages
    for page in pages:
        first = page.read_text(encoding="utf-8").splitlines()[0]
        m = re.match(r"<!-- Boundary: (.+?) \(([\w/.]+)\)", first)
        assert m, f"{page.name}: the first line must be '<!-- Boundary: Name (path/to/file.py) -->', not {first[:60]!r}"
        assert (ROOT / m.group(2)).is_file(), f"{page.name} names {m.group(2)}, which does not exist"


def test_the_readme_tables_are_the_ones_generated_from_bce():
    """README.md between the BCE markers is what scripts/bce_report.py prints now (run it with --write after code changes)."""
    spec = importlib.util.spec_from_file_location("bce_report", ROOT / "scripts" / "bce_report.py")
    report = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(report)
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    block = readme.split("<!-- BCE:BEGIN -->")[1].split("<!-- BCE:END -->")[0].strip()
    assert block == report.render().strip(), "README.md is out of date: run  python scripts/bce_report.py --write"
