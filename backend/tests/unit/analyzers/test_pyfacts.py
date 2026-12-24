import ast

import pytest

from app.analyzers.pyfacts import (
    Imported,
    ParseFailed,
    PyModule,
    dotted_name,
    final_name,
    kwarg,
    parse_module,
    resolve_module,
)

KNOWN = {"apps/a/main.py", "apps/a/routers/__init__.py", "apps/a/routers/users.py", "lib/x.py"}


def test_fact_table():
    m = parse_module(
        "apps/a/main.py",
        "from fastapi import FastAPI\nfrom .routers import users\nDAY = 86400\n"
        "app = FastAPI(debug=True)\n@app.get('/x')\ndef x():\n    pass\nif __name__ == '__main__':\n"
        "    run(app)\n",
    )
    assert isinstance(m, PyModule) and m.imports["users"] == Imported("routers", "users", 1)
    assert m.consts["DAY"] == 86400 and m.assigns["app"][1] == 4 and "x" in m.functions
    assert [dotted_name(c.func) for c in m.calls] == ["run"]


def test_resolution():
    assert (
        resolve_module("routers.users", "apps/a/main.py", level=0, app_root="apps/a", known=KNOWN)
        == "apps/a/routers/users.py"
    )
    assert (
        resolve_module("routers", "apps/a/main.py", level=1, app_root="apps/a", known=KNOWN)
        == "apps/a/routers/__init__.py"
    )
    assert (
        resolve_module("lib.x", "apps/a/main.py", level=0, app_root="apps/a", known=KNOWN)
        == "lib/x.py"
    )
    assert resolve_module("nope", "apps/a/main.py", level=0, app_root="apps/a", known=KNOWN) is None
    assert resolve_module("x", "apps/a/main.py", level=4, app_root="apps/a", known=KNOWN) is None


@pytest.mark.parametrize(
    "text,reason",
    [
        ("def f(:\n", "SyntaxError"),
        ('print "py2"\n', "SyntaxError"),
        ("a = 1\x00\n", "ValueError"),
        ("x = " + "(" * 50_000 + ")" * 50_000, None),
    ],
    ids=["syntax", "py2", "nul", "deep_parens"],  # a raw id breaks Windows' env limit
)
def test_parse_failures(text, reason):
    out = parse_module("bad.py", text)
    assert isinstance(out, ParseFailed) and (reason is None or out.reason == reason)


def test_node_cap_and_names():
    assert parse_module("x.py", "a = 1\n" * 10, max_nodes=5).truncated is True
    assert final_name(ast.parse("jwt.encode(x)").body[0].value.func) == "encode"


def test_import_forms_and_reassignment():
    m = parse_module(
        "pkg/m.py",
        "import os\nimport a.b as c\nimport x.y\nfrom . import views\nfrom ..core import *\n"
        "try:\n    from flask import Flask as F\nexcept ImportError:\n    F = None\n"
        "WEEK = 7 * DAY if False else 1\nDAY = 86400\nWEEK = 7 * DAY\nDAY = compute()\n"
        "app: F = F(__name__)\nclass V:\n    pass\nasync def h():\n    pass\napp.run()\n",
    )
    assert isinstance(m, PyModule) and m.truncated is False
    assert m.imports["os"] == Imported("os", None, 0)
    assert m.imports["c"] == Imported("a.b", None, 0)
    assert m.imports["x"] == Imported("x", None, 0)
    assert m.imports["views"] == Imported("", "views", 1)
    assert "*" not in m.imports and m.imports["F"] == Imported("flask", "Flask", 0)
    assert m.consts["WEEK"] == 7 * 86400 and "DAY" not in m.consts and "DAY" in m.assigns
    assert m.assigns["app"][1] == 14 and "V" in m.classes and "h" in m.functions
    assert [dotted_name(c.func) for c in m.calls] == ["app.run"]


def test_name_helpers():
    call = ast.parse("app.route('/x', methods=['POST'], **kw)").body[0].value
    assert dotted_name(call) == "app.route" and final_name(call) == "route"
    assert isinstance(kwarg(call, "methods"), ast.List) and kwarg(call, "nope") is None
    assert dotted_name(ast.parse("f().g").body[0].value) is None
    assert final_name(ast.parse("f().g").body[0].value) == "g"
    assert dotted_name(ast.parse("'x'").body[0].value) is None
    assert final_name(ast.parse("1").body[0].value) is None


def test_resolution_edges():
    known = {"pkg/__init__.py", "pkg/sub/mod.py", "pkg/sub/__init__.py", "top.py"}
    assert resolve_module("", "pkg/sub/mod.py", level=2, app_root=".", known=known) == (
        "pkg/__init__.py"
    )
    assert resolve_module("top", "pkg/sub/mod.py", level=3, app_root=".", known=known) == "top.py"
    assert resolve_module("mod", "pkg/sub/x.py", level=0, app_root="pkg", known=known) == (
        "pkg/sub/mod.py"
    )
    assert resolve_module("../top", "pkg/m.py", level=0, app_root=".", known=known) is None
    assert resolve_module("", "pkg/m.py", level=0, app_root=".", known=known) is None
