"""Python module fact tables (spec §5.3): parse once with ``ast.parse``, never execute.

``parse_module`` reads the top level of a module (descending into top-level ``if`` / ``try`` /
``with`` blocks, so ``if __name__ == "__main__":`` and ``try: import …`` count) into a
``PyModule``: imports, constant assignments (folded by ``textutil.const_value``), constructor
calls, functions, classes and expression calls. Adapters read the table; function bodies are
left in the tree for them. Node counting stops the fact walk at ``max_nodes``.
"""

from __future__ import annotations

import ast
import warnings
from collections.abc import Collection, Iterator
from dataclasses import dataclass, field

from app.analyzers.limits import PY_MAX_NODES
from app.analyzers.textutil import NOT_CONST, const_value

_FAIL_REASONS = (
    (SyntaxError, "SyntaxError"),
    (ValueError, "ValueError"),
    (RecursionError, "RecursionError"),
    (MemoryError, "MemoryError"),
)


@dataclass(frozen=True)
class Imported:
    """``from .routers import users`` → ``Imported("routers", "users", 1)``; ``import a.b as c``
    → ``Imported("a.b", None, 0)``."""

    module: str
    name: str | None
    level: int


@dataclass
class PyModule:
    rel: str
    tree: ast.Module
    imports: dict[str, Imported] = field(default_factory=dict)
    consts: dict[str, object] = field(default_factory=dict)  # top-level NAME = <const_value>
    assigns: dict[str, tuple[ast.Call, int]] = field(default_factory=dict)  # NAME = Call(...)
    functions: dict[str, ast.FunctionDef | ast.AsyncFunctionDef] = field(default_factory=dict)
    classes: dict[str, ast.ClassDef] = field(default_factory=dict)
    calls: list[ast.Call] = field(default_factory=list)  # module-level expression calls
    truncated: bool = False


@dataclass(frozen=True)
class ParseFailed:
    rel: str
    reason: str  # "SyntaxError" | "ValueError" | "RecursionError" | "MemoryError"


def _count_nodes(node: ast.AST, budget: int) -> int:
    """Nodes under ``node`` (itself included), counting no further than ``budget + 1``."""
    count = 0
    stack = [node]
    while stack:
        count += 1
        if count > budget:
            break
        stack.extend(ast.iter_child_nodes(stack.pop()))
    return count


def _nested(stmt: ast.stmt) -> Iterator[ast.stmt]:
    """``stmt`` and the statements of the ``if`` / ``try`` / ``with`` blocks under it."""
    stack = [stmt]
    while stack:
        node = stack.pop()
        yield node
        bodies: list[list[ast.stmt]] = []
        if isinstance(node, ast.If):
            bodies = [node.body, node.orelse]
        elif isinstance(node, ast.Try | ast.TryStar):
            bodies = [node.body, *(h.body for h in node.handlers), node.orelse, node.finalbody]
        elif isinstance(node, ast.With | ast.AsyncWith):
            bodies = [node.body]
        for body in reversed(bodies):
            stack.extend(reversed(body))


def _forget(module: PyModule, name: str) -> None:
    module.consts.pop(name, None)
    module.assigns.pop(name, None)


def _bind(module: PyModule, name: str, value: ast.expr, line: int) -> None:
    _forget(module, name)
    folded = const_value(value, module.consts)
    if folded is not NOT_CONST:
        module.consts[name] = folded
    elif isinstance(value, ast.Call):
        module.assigns[name] = (value, line)


def _target_names(target: ast.expr) -> Iterator[str]:
    stack = [target]
    while stack:
        node = stack.pop()
        if isinstance(node, ast.Name):
            yield node.id
        elif isinstance(node, ast.Tuple | ast.List):
            stack.extend(node.elts)
        elif isinstance(node, ast.Starred):
            stack.append(node.value)


def _record(module: PyModule, stmt: ast.stmt) -> None:
    if isinstance(stmt, ast.Import):
        for alias in stmt.names:
            if alias.asname:
                module.imports[alias.asname] = Imported(alias.name, None, 0)
            else:
                top = alias.name.split(".", 1)[0]
                module.imports[top] = Imported(top, None, 0)
    elif isinstance(stmt, ast.ImportFrom):
        for alias in stmt.names:
            if alias.name != "*":
                module.imports[alias.asname or alias.name] = Imported(
                    stmt.module or "", alias.name, stmt.level
                )
    elif isinstance(stmt, ast.Assign):
        for target in stmt.targets:
            if isinstance(target, ast.Name):
                _bind(module, target.id, stmt.value, stmt.lineno)
            else:
                for name in _target_names(target):
                    _forget(module, name)
    elif isinstance(stmt, ast.AnnAssign):
        if isinstance(stmt.target, ast.Name):
            if stmt.value is None:
                _forget(module, stmt.target.id)
            else:
                _bind(module, stmt.target.id, stmt.value, stmt.lineno)
    elif isinstance(stmt, ast.AugAssign):
        for name in _target_names(stmt.target):
            _forget(module, name)
    elif isinstance(stmt, ast.FunctionDef | ast.AsyncFunctionDef):
        module.functions[stmt.name] = stmt
    elif isinstance(stmt, ast.ClassDef):
        module.classes[stmt.name] = stmt
    elif isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call):
        module.calls.append(stmt.value)


def parse_module(rel: str, text: str, *, max_nodes: int = PY_MAX_NODES) -> PyModule | ParseFailed:
    """Parse ``text`` with ``ast.parse`` (never compiled or run) and build its fact table.

    ``SyntaxError`` (Python 2 included), ``ValueError`` (a NUL byte), ``RecursionError`` and
    ``MemoryError`` give ``ParseFailed``. Warnings the parser raises about upload text (invalid
    escape sequences and the like) are suppressed.
    """
    if "\x00" in text:
        return ParseFailed(rel, "ValueError")  # Python 3.12+ reports NUL as a SyntaxError
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            tree = ast.parse(text, filename=rel, type_comments=False)
    except (SyntaxError, ValueError, RecursionError, MemoryError) as exc:
        reason = next(name for kind, name in _FAIL_REASONS if isinstance(exc, kind))
        return ParseFailed(rel, reason)
    module = PyModule(rel=rel, tree=tree)
    seen = 1  # the Module node
    for stmt in tree.body:
        seen += _count_nodes(stmt, max_nodes - seen)
        if seen > max_nodes:
            module.truncated = True
            break
        for nested in _nested(stmt):
            _record(module, nested)
    return module


def _parts(dotted: str) -> list[str] | None:
    if not dotted:
        return []
    parts = dotted.split(".")
    return parts if all(p.isidentifier() for p in parts) else None


def _join(*parts: str) -> str:
    return "/".join(p for p in parts if p)


def _candidates(base: str, parts: list[str]) -> tuple[str, ...]:
    if not parts:
        return (_join(base, "__init__.py"),)
    stem = _join(base, *parts)
    return (stem + ".py", stem + "/__init__.py")


def resolve_module(
    dotted: str, importing: str, *, level: int, app_root: str, known: Collection[str]
) -> str | None:
    """The upload-relative file a module name refers to, or None.

    Relative imports (``level`` dots) start from the importing file's package; absolute ones
    try every directory from the importing file's up to ``app_root``, then the upload root.
    Each directory tries ``<dir>/<a>/<b>.py`` then ``<dir>/<a>/<b>/__init__.py``.
    """
    parts = _parts(dotted)
    if parts is None:
        return None
    dirs = importing.replace("\\", "/").split("/")[:-1]
    if level > 0:
        if level - 1 > len(dirs):
            return None
        bases = ["/".join(dirs[: len(dirs) - (level - 1)])]
    else:
        if not parts:
            return None
        root = "" if app_root in (".", "") else app_root.strip("/")
        bases = []
        for depth in range(len(dirs), -1, -1):
            here = "/".join(dirs[:depth])
            if root and here != root and not here.startswith(root + "/"):
                break
            bases.append(here)
            if here == root:
                break
        if "" not in bases:
            bases.append("")
    for base in bases:
        for candidate in _candidates(base, parts):
            if candidate in known:
                return candidate
    return None


def _unwrap_calls(node: ast.AST) -> ast.AST:
    while isinstance(node, ast.Call):
        node = node.func
    return node


def dotted_name(node: ast.AST) -> str | None:
    """``Name`` / ``Attribute`` chain → ``"app.route"``; a ``Call`` → its function's name;
    anything else (a call or subscript inside the chain included) → None."""
    node = _unwrap_calls(node)
    attrs: list[str] = []
    while isinstance(node, ast.Attribute):
        attrs.append(node.attr)
        node = node.value
    if not isinstance(node, ast.Name):
        return None
    attrs.append(node.id)
    return ".".join(reversed(attrs))


def final_name(node: ast.AST) -> str | None:
    """The last component: ``jwt.encode`` → ``"encode"``; a ``Call`` → its function's."""
    node = _unwrap_calls(node)
    if isinstance(node, ast.Attribute):
        return node.attr
    if isinstance(node, ast.Name):
        return node.id
    return None


def kwarg(call: ast.Call, name: str) -> ast.expr | None:
    """The value of keyword argument ``name`` (``**spread`` ignored), or None."""
    for keyword in call.keywords:
        if keyword.arg == name:
            return keyword.value
    return None
