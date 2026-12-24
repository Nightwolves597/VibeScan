# The child must not pull in the backend's heavy layers.
import ast
import sys
from pathlib import Path

import app.analyzers

ALLOWED_THIRD_PARTY = {"regex"}


def test_child_modules_import_only_stdlib_regex_and_the_package():
    root = Path(app.analyzers.__file__).parent
    bad = []
    for path in root.rglob("*.py"):
        if path.name == "run.py":
            continue  # parent side
        for n in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            names = (
                [a.name for a in n.names]
                if isinstance(n, ast.Import)
                else ([n.module or ""] if isinstance(n, ast.ImportFrom) and n.level == 0 else [])
            )
            for name in names:
                top = name.split(".")[0]
                if top == "app" and not name.startswith("app.analyzers"):
                    bad.append((path.name, name))
                elif (
                    top != "app"
                    and top not in ALLOWED_THIRD_PARTY
                    and top not in sys.stdlib_module_names
                ):
                    bad.append((path.name, name))
    assert bad == []
