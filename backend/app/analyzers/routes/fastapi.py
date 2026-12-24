"""FastAPI adapter (spec §5.3.2; auth and limiters per the §5.2 FastAPI row).

Reads the ``pyfacts`` tables of every parsed module under the app root (files under a deeper
directory that builds its own ``FastAPI(...)`` belong to that app). ``FastAPI(...)`` and
``APIRouter(...)`` assignments are the route objects; ``include_router`` calls join their
prefixes; names are followed through imports (``from .routers import users`` → ``users.router``)
with ``resolve_module``. A router no include reaches is ``unmounted``, or ``prefix_unknown``
when some ``include_router`` names a router we could not resolve (it may be that one).
App-wide guards and limits (``FastAPI(dependencies=…)``, middleware) cover only the routes of
the FastAPI object they sit on; a router no app reaches gets none of them.
Nothing here imports or runs the upload.
"""

from __future__ import annotations

import ast
from collections import defaultdict
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from app.analyzers.classify import PASSWORD_FIELDS, WRITE_CALLS, is_login_call
from app.analyzers.guards import auth_word, limit_word, resolve_auth, resolve_limit
from app.analyzers.limits import IMPORT_HOPS, INCLUDE_DEPTH
from app.analyzers.model import (
    BODY_KINDS,
    METHODS,
    App,
    Evidence,
    Route,
    Site,
    State,
    app_id_for,
    cap_evidence,
)
from app.analyzers.paths import UNKNOWN_PREFIX, fastapi_path, join_paths
from app.analyzers.pyfacts import PyModule, dotted_name, final_name, kwarg, resolve_module
from app.analyzers.routes import AdapterResult, make_route
from app.analyzers.textutil import NOT_CONST, const_value

if TYPE_CHECKING:
    from app.analyzers.corpus import Corpus
    from app.analyzers.detect import AppRoot
    from app.analyzers.guards import Edge

FRAMEWORK = "fastapi"
VERBS = ("get", "post", "put", "patch", "delete", "options", "head")
WEBSOCKET_DECORATORS = ("websocket", "websocket_route")
EXPLICIT_DEPS = frozenset(
    {
        "get_current_user",
        "get_current_active_user",
        "current_user",
        "oauth2_scheme",
        "verify_token",
        "require_user",
        "require_admin",
    }
)
SCHEME_CLASSES = frozenset(
    {"HTTPBearer", "HTTPBasic", "APIKeyHeader", "APIKeyCookie", "OAuth2PasswordBearer"}
)
# Request forms that carry a password: a body, never an auth dependency (``OAuth`` would
# otherwise match AUTH_WORD on the token endpoint itself).
PASSWORD_FORMS = frozenset({"OAuth2PasswordRequestForm", "OAuth2PasswordRequestFormStrict"})
DEP_CALLS = frozenset({"Depends", "Security"})
DEBUG_CTORS = frozenset({"FastAPI", "Starlette"})
SLOWAPI_MIDDLEWARE = frozenset({"SlowAPIMiddleware", "SlowAPIASGIMiddleware"})
LIMITER_LIBS = ("slowapi", "fastapi_limiter")
BIND_ALL_HOSTS = ("0.0.0.0", "::")
DEV_MODULES = frozenset({"dev.py", "local.py", "development.py"})
MODEL_BASES = frozenset({"BaseModel", "SQLModel"})
PARAM_BODY = {"Body": "json", "Form": "form", "File": "multipart", "Query": "query"}
REQUEST_READS = {"json": "json", "form": "form", "body": "raw"}
SIGNATURE_CALLS = ("construct_event", "compare_digest", "verify_signature")
SIGNATURE_HEADERS = ("x-hub-signature", "stripe-signature")
_DENIED = frozenset({401, 403})
_DENIED_NAMES = frozenset({"HTTP_401_UNAUTHORIZED", "HTTP_403_FORBIDDEN"})
_MOUNTS_MAX = 32  # mount contexts kept per router (diamond includes stay bounded)
# Weakest first: the reverse of resolve_auth / resolve_limit precedence. A route mounted
# twice the same way keeps the weakest state either mount gives it.
_AUTH_RANK = {"none": 0, "edge": 1, "unknown": 2, "heuristic": 3, "global": 4, "explicit": 5}
_LIMIT_RANK = {"none": 0, "edge": 1, "global": 2, "router": 3, "route": 4, "exempt": 5}
_TYPE_DEPTH = 4
_BASES_MAX = 16  # distinct bases followed per model class (repeats count once)
# Request-path reads that make a middleware's rejection path-dependent (finding I6).
_PATH_ATTRS = frozenset({"url", "path", "raw_path", "root_path", "base_url", "path_params"})
_PATH_KEYS = frozenset({"path", "raw_path", "root_path"})
_ALIAS_PASSES = 4  # ``p = request.url.path; q = p`` re-bindings followed
_GATE_NODES_MAX = 50_000  # nodes read per middleware body; past it the gate is unknown

Key = tuple[str, str]  # (defining module, variable name)
Func = ast.FunctionDef | ast.AsyncFunctionDef


def _dir(rel: str) -> str:
    return rel.rsplit("/", 1)[0] if "/" in rel else ""


def _within(path_dir: str, root: str) -> bool:
    return root == "" or path_dir == root or path_dir.startswith(root + "/")


def _statements(body: list[ast.stmt]) -> Iterator[ast.stmt]:
    """Statements of ``body`` and of the ``if`` / ``try`` / ``with`` blocks under them."""
    stack = list(reversed(body))
    while stack:
        node = stack.pop()
        yield node
        nested: list[ast.stmt] = []
        if isinstance(node, ast.If):
            nested = [*node.body, *node.orelse]
        elif isinstance(node, ast.Try | ast.TryStar):
            nested = [*node.body, *(s for h in node.handlers for s in h.body)]
            nested += [*node.orelse, *node.finalbody]
        elif isinstance(node, ast.With | ast.AsyncWith):
            nested = list(node.body)
        stack.extend(reversed(nested))


def _walk_body(fn: Func) -> Iterator[ast.AST]:
    """Every node of the function's body (decorators and defaults excluded)."""
    for stmt in fn.body:
        yield from ast.walk(stmt)


def _const(node: ast.AST | None, module: PyModule) -> object:
    return NOT_CONST if node is None else const_value(node, module.consts)


def _arg(call: ast.Call, index: int, name: str) -> ast.expr | None:
    """Positional argument ``index``, else keyword ``name``."""
    if len(call.args) > index and not isinstance(call.args[index], ast.Starred):
        return call.args[index]
    return kwarg(call, name)


def _split_annotated(node: ast.expr | None) -> tuple[ast.expr | None, list[ast.expr]]:
    """``Annotated[T, m1, m2]`` → ``(T, [m1, m2])``; anything else → ``(node, [])``."""
    if (
        isinstance(node, ast.Subscript)
        and final_name(node.value) == "Annotated"
        and isinstance(node.slice, ast.Tuple)
        and node.slice.elts
    ):
        return node.slice.elts[0], list(node.slice.elts[1:])
    return node, []


def _type_nodes(node: ast.expr | None, depth: int = _TYPE_DEPTH) -> list[ast.expr]:
    """The named types in an annotation: ``Optional[Item]`` / ``list[UploadFile]`` /
    ``Item | None`` → the ``Item`` / ``UploadFile`` / ``None`` name nodes."""
    if node is None or depth <= 0:
        return []
    if isinstance(node, ast.Name | ast.Attribute):
        return [node]
    if isinstance(node, ast.Subscript):
        inner = node.slice.elts if isinstance(node.slice, ast.Tuple) else [node.slice]
        return [t for item in inner for t in _type_nodes(item, depth - 1)]
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
        return _type_nodes(node.left, depth - 1) + _type_nodes(node.right, depth - 1)
    return []


def _deny_kind(node: ast.AST) -> str | None:
    """``"marker"`` for an ``Authorization`` read, ``"reject"`` for a 401 / 403 answer or
    raise, else None."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return "marker" if node.value.lower() == "authorization" else None
    if isinstance(node, ast.Attribute) and node.attr in _DENIED_NAMES:
        return "reject"
    if isinstance(node, ast.Call):
        code = kwarg(node, "status_code")
        name = final_name(node.func) or ""
        if code is None and node.args and name.endswith(("Exception", "Response", "Error")):
            code = node.args[0]
        if isinstance(code, ast.Constant) and type(code.value) is int and code.value in _DENIED:
            return "reject"
    return None


def _path_aliases(fn: Func) -> set[str]:
    """Local names bound from the request path (``path = request.url.path``), followed
    through at most ``_ALIAS_PASSES`` re-bindings."""
    binds: list[tuple[str, ast.expr]] = []
    for node in _walk_body(fn):
        if isinstance(node, ast.Assign) and len(node.targets) == 1:
            target, value = node.targets[0], node.value
        elif isinstance(node, ast.AnnAssign | ast.NamedExpr) and node.value is not None:
            target, value = node.target, node.value
        else:
            continue
        if isinstance(target, ast.Name):
            binds.append((target.id, value))
    aliases: set[str] = set()
    for _ in range(_ALIAS_PASSES):
        grown = {name for name, value in binds if _reads_path(value, aliases)} - aliases
        if not grown:
            break
        aliases |= grown
    return aliases


def _reads_path(node: ast.AST, aliases: set[str]) -> bool:
    """The expression reads the request path: ``request.url`` / ``.path`` / ``.path_params``,
    ``request.scope["path"]``, or a local name bound from one of them."""
    for n in ast.walk(node):
        if isinstance(n, ast.Attribute) and n.attr in _PATH_ATTRS:
            return True
        if isinstance(n, ast.Subscript):
            key = n.slice
            if isinstance(key, ast.Constant) and key.value in _PATH_KEYS:
                return True
        if isinstance(n, ast.Name) and n.id in aliases:
            return True
    return False


def _passes_on_path(stmt: ast.stmt, aliases: set[str]) -> bool:
    """``if <path>: … return …`` where some ``return`` in a branch is not a rejection: the
    paths it matches skip whatever guard follows (an allowlist)."""
    if not isinstance(stmt, ast.If) or not _reads_path(stmt.test, aliases):
        return False
    for node in (n for branch in (*stmt.body, *stmt.orelse) for n in ast.walk(branch)):
        if isinstance(node, ast.Return) and (
            node.value is None or not any(_deny_kind(n) for n in ast.walk(node.value))
        ):
            return True
    return False


def _gate_scope(fn: Func) -> str | None:
    """Whether a middleware body guards every path: ``"global"`` when some 401 / 403 does not
    depend on the request path (with no rejection at all, some ``Authorization`` read does
    not); ``"unknown"`` when every one sits under a condition reading the path, in the
    ``else`` of one, or after an earlier ``if <path>: return …`` that lets some paths through
    (or the body is too large to read); None when the body neither rejects nor reads
    ``Authorization``. One pass over at most ``_GATE_NODES_MAX`` nodes, no recursion."""
    aliases = _path_aliases(fn)
    found: dict[str, list[bool]] = {"reject": [], "marker": []}  # kind -> path-dependent?
    stack: list[tuple[ast.AST, bool]] = []

    def push_block(body: list[ast.stmt], dependent: bool) -> None:
        flags: list[bool] = []
        for stmt in body:
            flags.append(dependent)
            dependent = dependent or _passes_on_path(stmt, aliases)
        stack.extend(reversed([*zip(body, flags, strict=True)]))

    push_block(fn.body, False)
    seen = 0
    while stack:
        seen += 1
        if seen > _GATE_NODES_MAX:
            return "unknown"
        node, dep = stack.pop()
        kind = _deny_kind(node)
        if kind is not None:
            found[kind].append(dep)
        if isinstance(node, ast.If | ast.While):
            branch = dep or _reads_path(node.test, aliases)
            stack.append((node.test, branch))
            push_block(node.orelse, branch)
            push_block(node.body, branch)
        elif isinstance(node, ast.Match):
            branch = dep or _reads_path(node.subject, aliases)
            stack.append((node.subject, branch))
            for case in reversed(node.cases):
                push_block(case.body, branch)
                if case.guard is not None:
                    stack.append((case.guard, branch))
        elif isinstance(node, ast.IfExp):
            branch = dep or _reads_path(node.test, aliases)
            stack.extend([(node.orelse, branch), (node.body, branch), (node.test, branch)])
        elif isinstance(node, ast.BoolOp):
            branch = dep or any(_reads_path(v, aliases) for v in node.values)
            stack.extend((v, branch) for v in reversed(node.values))
        else:
            blocks = [
                getattr(node, name)
                for name in ("body", "orelse", "finalbody")
                if isinstance(getattr(node, name, None), list)
            ]
            if blocks and all(isinstance(s, ast.stmt) for b in blocks for s in b):
                for handler in reversed(getattr(node, "handlers", [])):
                    push_block(handler.body, dep)
                for block in reversed(blocks):
                    push_block(block, dep)
                rest = [
                    child
                    for child in ast.iter_child_nodes(node)
                    if not isinstance(child, ast.stmt | ast.excepthandler)
                ]
            else:
                rest = list(ast.iter_child_nodes(node))
            stack.extend((child, dep) for child in reversed(rest))
    for kind in ("reject", "marker"):
        if found[kind]:
            return "unknown" if all(found[kind]) else "global"
    return None


@dataclass
class _Deps:
    auth: list[Evidence] = field(default_factory=list)
    limit: list[Evidence] = field(default_factory=list)
    unknown: bool = False

    def extend(self, other: _Deps) -> None:
        self.auth.extend(other.auth)
        self.limit.extend(other.limit)
        self.unknown = self.unknown or other.unknown

    @property
    def empty(self) -> bool:
        return not self.auth and not self.limit and not self.unknown


@dataclass
class _Obj:
    key: Key
    kind: str  # "app" | "router"
    call: ast.Call
    line: int
    prefix: str | None  # None: not a literal
    deps: _Deps


@dataclass
class _Include:
    parent: Key | None
    child: Key | None
    prefix: str | None
    deps: _Deps
    via_import: bool


@dataclass
class _Mount:
    prefix: str
    status: str  # resolved | prefix_unknown | unmounted
    deps: _Deps
    via_import: bool
    app: Key | None = None  # the FastAPI object this mount descends from (None: not known)


@dataclass
class _Reg:
    obj: Key
    rel: str
    line: int
    kind: str
    methods: list[str]
    path: str | None
    handler: str | None
    fn: Func | None
    fn_rel: str
    deps: ast.expr | None
    decorators: list[ast.expr]
    via_import: bool


@dataclass
class _Handler:
    deps: _Deps = field(default_factory=_Deps)
    body: set[str] = field(default_factory=set)
    markers: set[str] = field(default_factory=set)
    login: bool = False
    write: bool = False


def _extend(prefix: str, status: str, part: str | None) -> tuple[str, str]:
    if part is None:
        return UNKNOWN_PREFIX, "prefix_unknown" if status == "resolved" else status
    return (join_paths(prefix, part) if part else prefix), status


class _Adapter:
    def __init__(self, root: AppRoot, corpus: Corpus, edge: Edge) -> None:
        self.root = root
        self.corpus = corpus
        self.edge = edge
        self.root_dir = "" if root.root in (".", "") else root.root.strip("/")
        self.known = set(corpus.py)
        self.app = App(
            id=app_id_for(FRAMEWORK, root.root),
            framework=FRAMEWORK,
            root=root.root,
            entry_file=root.entry_file,
            entry_line=root.entry_line,
        )
        self.files = self._files()
        self._aliases: dict[str, dict[str, ast.expr]] = {}
        # (defining module, class name, depth left) -> _model's answer, for the adapter's
        # lifetime: repeated and shared bases are walked once, not once per path to them.
        self._models: dict[tuple[str, str, int], bool | None] = {}
        self.objs: dict[Key, _Obj] = {}
        self.includes: list[_Include] = []
        self.mounts: dict[Key, list[_Mount]] = defaultdict(list)
        # App-level guards and limits, per FastAPI object: one app's guard never covers
        # another app's routes.
        self.app_deps: dict[Key, _Deps] = defaultdict(_Deps)
        self.slowapi_mw: dict[Key, list[Evidence]] = defaultdict(list)
        self.sites: list[Site] = []
        self.limiter_libs: list[str] = []

    # --- files and name resolution ---------------------------------------------------------

    def _files(self) -> list[str]:
        """Parsed modules under the root, minus those of deeper roots with their own app."""
        under = [rel for rel in self.corpus.under(self.root.root) if rel in self.corpus.py]
        nested = set()
        for rel in under:
            d = _dir(rel)
            if d != self.root_dir and any(
                final_name(call.func) == "FastAPI"
                for call, _ in self.corpus.py[rel].assigns.values()
            ):
                nested.add(d)
        return [rel for rel in under if not any(_within(_dir(rel), d) for d in nested)]

    def _module(self, dotted: str, importing: str, level: int) -> str | None:
        return resolve_module(
            dotted, importing, level=level, app_root=self.root.root, known=self.known
        )

    def _module_named(self, rel: str, name: str) -> str | None:
        """The module file a local name denotes (``import x as name`` or a submodule
        imported with ``from pkg import name``)."""
        imp = self.corpus.py[rel].imports.get(name)
        if imp is None:
            return None
        if imp.name is None:
            return self._module(imp.module, rel, imp.level)
        dotted = f"{imp.module}.{imp.name}" if imp.module else imp.name
        return self._module(dotted, rel, imp.level)

    def _ref(self, rel: str, expr: ast.AST | None) -> tuple[str, str] | None:
        """``name`` → ``(rel, name)``; ``mod.sub.name`` → ``(<file of mod.sub>, name)``."""
        if not isinstance(expr, ast.Name | ast.Attribute):
            return None
        dotted = dotted_name(expr)
        if not dotted:
            return None
        parts = dotted.split(".")
        if len(parts) == 1:
            return rel, parts[0]
        mod = self._module_named(rel, parts[0])
        for part in parts[1:-1]:
            if mod is None:
                return None
            mod = self._module(part, mod, 1)
        return None if mod is None else (mod, parts[-1])

    def _find(
        self, rel: str, name: str, pick: Callable[[PyModule, str], object], hops: int = IMPORT_HOPS
    ) -> tuple[str, str, object] | None:
        """``pick(module, name)`` in ``rel``, else followed through ``from … import name``
        (at most ``hops`` re-exports): ``(defining module, name there, value)``."""
        module = self.corpus.py.get(rel)
        if module is None:
            return None
        value = pick(module, name)
        if value is not None:
            return rel, name, value
        imp = module.imports.get(name)
        if hops <= 0 or imp is None or imp.name is None:
            return None
        target = self._module(imp.module, rel, imp.level)
        return None if target is None else self._find(target, imp.name, pick, hops - 1)

    def _find_ref(
        self, rel: str, expr: ast.AST | None, pick: Callable[[PyModule, str], object]
    ) -> tuple[str, str, object] | None:
        ref = self._ref(rel, expr)
        return None if ref is None else self._find(ref[0], ref[1], pick)

    @staticmethod
    def _pick_assign(module: PyModule, name: str) -> object:
        return module.assigns.get(name)

    @staticmethod
    def _pick_class(module: PyModule, name: str) -> object:
        return module.classes.get(name)

    @staticmethod
    def _pick_function(module: PyModule, name: str) -> object:
        return module.functions.get(name)

    def _pick_alias(self, module: PyModule, name: str) -> object:
        return self._aliases_of(module).get(name)

    def _aliases_of(self, module: PyModule) -> dict[str, ast.expr]:
        """Module-level ``Name = Annotated[...]`` aliases (also ``type Name = …``)."""
        if module.rel not in self._aliases:
            out: dict[str, ast.expr] = {}
            for stmt in _statements(module.tree.body):
                target: ast.expr | None = None
                value: ast.expr | None = None
                if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1:
                    target, value = stmt.targets[0], stmt.value
                elif isinstance(stmt, ast.AnnAssign):
                    target, value = stmt.target, stmt.value
                elif isinstance(stmt, ast.TypeAlias):
                    target, value = stmt.name, stmt.value
                if isinstance(target, ast.Name) and _split_annotated(value)[1]:
                    out[target.id] = value  # type: ignore[assignment]
            self._aliases[module.rel] = out
        return self._aliases[module.rel]

    def _obj(self, rel: str, expr: ast.AST | None) -> Key | None:
        found = self._find_ref(rel, expr, self._pick_assign)
        if found is None:
            return None
        key = (found[0], found[1])
        return key if key in self.objs else None

    def _ctor(self, rel: str, expr: ast.AST | None) -> str | None:
        """Final name of the constructor a name was assigned from (through imports)."""
        found = self._find_ref(rel, expr, self._pick_assign)
        if found is None:
            return None
        call, _line = found[2]  # type: ignore[misc]
        return final_name(call.func)

    # --- dependencies ----------------------------------------------------------------------

    def _dep(self, rel: str, call: ast.Call, scope: str, annotation: ast.expr | None) -> _Deps:
        """One ``Depends(f)`` / ``Security(f)``: explicit when ``f`` is a listed name or an
        instance of a listed scheme class, heuristic when ``auth_word(f)``; ``RateLimiter``
        is a limit."""
        out = _Deps()
        target = _arg(call, 0, "dependency")
        if target is None:  # Depends() takes the annotation's class
            target = annotation
        kind = (final_name(call.func) or "Depends").lower()
        if isinstance(target, ast.Call):
            name = final_name(target.func)
            ctor = name
        elif isinstance(target, ast.Name | ast.Attribute):
            name = final_name(target)
            ctor = self._ctor(rel, target)
        else:
            return out
        if not name or name in PASSWORD_FORMS:
            return out
        line = call.lineno
        if ctor == "RateLimiter":
            out.limit.append(Evidence("RateLimiter", scope, "explicit", rel, line))
        elif name in EXPLICIT_DEPS or name in SCHEME_CLASSES or ctor in SCHEME_CLASSES:
            out.auth.append(Evidence(f"{kind}:{name}", scope, "explicit", rel, line))
        elif auth_word(name):
            out.auth.append(Evidence(f"{kind}:{name}", scope, "heuristic", rel, line))
        return out

    def _deps_list(self, rel: str, node: ast.expr | None, scope: str) -> _Deps:
        """A ``dependencies=[...]`` value; anything but a list/tuple literal is unknown."""
        out = _Deps()
        if node is None:
            return out
        if not isinstance(node, ast.List | ast.Tuple):
            out.unknown = True
            return out
        for item in node.elts:
            if isinstance(item, ast.Call) and final_name(item.func) in DEP_CALLS:
                out.extend(self._dep(rel, item, scope, None))
            else:
                out.unknown = True
        return out

    # --- objects, includes, mounts ---------------------------------------------------------

    def _prefix(self, rel: str, call: ast.Call) -> str | None:
        node = kwarg(call, "prefix")
        if node is None:
            return ""
        value = _const(node, self.corpus.py[rel])
        return value if isinstance(value, str) else None

    def _collect_objects(self) -> None:
        for rel in self.files:
            for name, (call, line) in self.corpus.py[rel].assigns.items():
                ctor = final_name(call.func)
                if ctor == "FastAPI":
                    deps = self._deps_list(rel, kwarg(call, "dependencies"), "app")
                    self.app_deps[(rel, name)].extend(deps)
                    self.objs[(rel, name)] = _Obj((rel, name), "app", call, line, "", _Deps())
                elif ctor == "APIRouter":
                    deps = self._deps_list(rel, kwarg(call, "dependencies"), "router")
                    prefix = self._prefix(rel, call)
                    self.objs[(rel, name)] = _Obj((rel, name), "router", call, line, prefix, deps)

    def _collect_includes(self) -> None:
        for rel in self.files:
            for call in self.corpus.py[rel].calls:
                func = call.func
                if not isinstance(func, ast.Attribute) or func.attr != "include_router":
                    continue
                parent = self._obj(rel, func.value)
                child_expr = _arg(call, 0, "router")
                child = self._obj(rel, child_expr)
                if child is not None and self.objs[child].kind != "router":
                    child = None
                self.includes.append(
                    _Include(
                        parent=parent,
                        child=child,
                        prefix=self._prefix(rel, call),
                        deps=self._deps_list(rel, kwarg(call, "dependencies"), "router"),
                        via_import=child is not None and child[0] != rel,
                    )
                )

    def _enter(self, key: Key, parent: _Mount, inc: _Include | None) -> _Mount:
        obj = self.objs[key]
        prefix, status = parent.prefix, parent.status
        for part in (inc.prefix if inc else "", obj.prefix):
            prefix, status = _extend(prefix, status, part)
        deps = _Deps(list(parent.deps.auth), list(parent.deps.limit), parent.deps.unknown)
        if inc is not None:
            deps.extend(inc.deps)
        deps.extend(obj.deps)
        via = parent.via_import or (inc.via_import if inc else False)
        return _Mount(prefix, status, deps, via, parent.app)

    def _walk(self, key: Key, mount: _Mount, depth: int, chain: frozenset[Key]) -> None:
        if len(self.mounts[key]) >= _MOUNTS_MAX:
            return
        self.mounts[key].append(mount)
        if depth >= INCLUDE_DEPTH:
            return
        for inc in self.includes:
            if inc.parent != key or inc.child is None or inc.child in chain:
                continue
            child = inc.child
            self._walk(child, self._enter(child, mount, inc), depth + 1, chain | {child})

    def _build_mounts(self) -> None:
        for key in sorted(k for k, o in self.objs.items() if o.kind == "app"):
            self._walk(key, _Mount("", "resolved", _Deps(), False, key), 0, frozenset({key}))
        lost_parent = _Mount(UNKNOWN_PREFIX, "prefix_unknown", _Deps(), False)
        for inc in self.includes:
            if inc.parent is None and inc.child is not None:
                child = inc.child
                self._walk(child, self._enter(child, lost_parent, inc), 1, frozenset({child}))
        unresolved = [inc for inc in self.includes if inc.child is None]
        if unresolved:
            # A router we could not see was included: an orphan may be that router, and
            # guards on that include may cover it.
            guarded = any(not inc.deps.empty for inc in unresolved)
            base = _Mount(UNKNOWN_PREFIX, "prefix_unknown", _Deps(unknown=guarded), False)
        else:
            base = _Mount("", "unmounted", _Deps(), False)
        children = {inc.child for inc in self.includes if inc.child is not None}
        routers = sorted(k for k, o in self.objs.items() if o.kind == "router")
        for key in sorted(routers, key=lambda k: (k in children, k)):
            if key not in self.mounts:
                self._walk(key, self._enter(key, base, None), 0, frozenset({key}))

    # --- registrations ---------------------------------------------------------------------

    def _functions(self, rel: str) -> Iterator[Func]:
        for stmt in _statements(self.corpus.py[rel].tree.body):
            if isinstance(stmt, ast.FunctionDef | ast.AsyncFunctionDef):
                yield stmt

    def _methods(self, module: PyModule, node: ast.expr | None) -> list[str]:
        if node is None:
            return ["GET"]
        value = _const(node, module)
        if isinstance(value, str):
            value = [value]
        if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
            return ["*"]
        wanted = {v.upper() for v in value}  # type: ignore[union-attr]
        return [m for m in METHODS if m != "*" and m in wanted] or ["*"]

    def _path(self, module: PyModule, node: ast.expr | None) -> str | None:
        value = _const(node, module)
        return value if isinstance(value, str) else None

    def _collect_registrations(self) -> list[_Reg]:
        regs: list[_Reg] = []
        for rel in self.files:
            module = self.corpus.py[rel]
            for fn in self._functions(rel):
                for dec in fn.decorator_list:
                    if not isinstance(dec, ast.Call) or not isinstance(dec.func, ast.Attribute):
                        continue
                    attr = dec.func.attr
                    if attr in VERBS:
                        kind, methods = "route", [attr.upper()]
                    elif attr == "api_route":
                        kind, methods = "route", self._methods(module, kwarg(dec, "methods"))
                    elif attr in WEBSOCKET_DECORATORS:
                        kind, methods = "websocket", ["GET"]
                    else:
                        continue
                    key = self._obj(rel, dec.func.value)
                    if key is None:
                        continue
                    regs.append(
                        _Reg(
                            obj=key,
                            rel=rel,
                            line=dec.lineno,
                            kind=kind,
                            methods=methods,
                            path=self._path(module, _arg(dec, 0, "path")),
                            handler=fn.name,
                            fn=fn,
                            fn_rel=rel,
                            deps=kwarg(dec, "dependencies"),
                            decorators=list(fn.decorator_list),
                            via_import=key[0] != rel,
                        )
                    )
            for call in module.calls:
                func = call.func
                if not isinstance(func, ast.Attribute):
                    continue
                if func.attr == "add_api_route":
                    kind, methods = "route", self._methods(module, kwarg(call, "methods"))
                elif func.attr == "add_api_websocket_route":
                    kind, methods = "websocket", ["GET"]
                else:
                    continue
                key = self._obj(rel, func.value)
                if key is None:
                    continue
                endpoint = _arg(call, 1, "endpoint")
                found = self._find_ref(rel, endpoint, self._pick_function)
                fn = found[2] if found else None
                regs.append(
                    _Reg(
                        obj=key,
                        rel=rel,
                        line=call.lineno,
                        kind=kind,
                        methods=methods,
                        path=self._path(module, _arg(call, 0, "path")),
                        handler=final_name(endpoint) if endpoint is not None else None,
                        fn=fn,  # type: ignore[arg-type]
                        fn_rel=found[0] if found else rel,
                        deps=kwarg(call, "dependencies"),
                        decorators=[],
                        via_import=key[0] != rel,
                    )
                )
        return regs

    # --- handler facts ---------------------------------------------------------------------

    def _model(self, rel: str, node: ast.expr, depth: int = _TYPE_DEPTH) -> bool | None:
        """For a pydantic model annotation: whether it has a password field; None when the
        annotation is not a ``BaseModel`` subclass we can see. Memoized per class and depth;
        each class follows at most ``_BASES_MAX`` distinct bases."""
        found = self._find_ref(rel, node, self._pick_class)
        if found is None or depth <= 0:
            return None
        cls_rel, name, cls = found
        memo = (cls_rel, name, depth)
        if memo in self._models:
            return self._models[memo]
        assert isinstance(cls, ast.ClassDef)
        password = any(
            isinstance(s, ast.AnnAssign)
            and isinstance(s.target, ast.Name)
            and s.target.id in PASSWORD_FIELDS
            for s in cls.body
        )
        is_model = False
        spellings: set[str] = set()
        targets: set[tuple[str, str]] = set()
        for base in cls.bases:
            spelled = dotted_name(base) or ast.dump(base)
            if spelled in spellings:
                continue
            if len(spellings) >= _BASES_MAX:
                break
            spellings.add(spelled)
            if final_name(base) in MODEL_BASES:
                is_model = True
                continue
            target = self._find_ref(cls_rel, base, self._pick_class)
            if target is None or (target[0], target[1]) in targets:
                continue
            targets.add((target[0], target[1]))
            inherited = self._model(cls_rel, base, depth - 1)
            if inherited is not None:
                is_model = True
                password = password or inherited
        result = password if is_model else None
        self._models[memo] = result
        return result

    def _param_facts(self, rel: str, fn: Func, facts: _Handler) -> set[str]:
        """Dependencies and body kinds from the parameters; returns the ``Request`` names."""
        args = fn.args
        positional = [*args.posonlyargs, *args.args]
        defaults: list[ast.expr | None] = [None] * (len(positional) - len(args.defaults))
        defaults += list(args.defaults)
        pairs = [*zip(positional, defaults, strict=True)]
        pairs += [*zip(args.kwonlyargs, args.kw_defaults, strict=True)]
        requests: set[str] = set()
        for arg, default in pairs:
            annotation = arg.annotation
            if isinstance(annotation, ast.Name | ast.Attribute):
                alias = self._find_ref(rel, annotation, self._pick_alias)
                if alias is not None:
                    annotation = alias[2]  # type: ignore[assignment]
            base, meta = _split_annotated(annotation)
            for item in (*meta, default):
                if not isinstance(item, ast.Call):
                    continue
                name = final_name(item.func)
                if name in DEP_CALLS:
                    facts.deps.extend(self._dep(rel, item, "route", base))
                elif name in PARAM_BODY:
                    facts.body.add(PARAM_BODY[name])
                    if name == "Form" and arg.arg in PASSWORD_FIELDS:
                        facts.markers.add("reads_password")
            names = [(t, final_name(t)) for t in _type_nodes(base)]
            if not names and annotation is None and arg.arg == "request":
                requests.add(arg.arg)
            for node, name in names:
                if name == "Request":
                    requests.add(arg.arg)
                elif name == "UploadFile":
                    facts.body.add("multipart")
                elif name in PASSWORD_FORMS:
                    facts.body.add("form")
                    facts.markers.add("reads_password")
                elif name not in ("None", "str", "int", "float", "bool"):
                    password = self._model(rel, node)
                    if password is not None:
                        facts.body.add("json")
                        if password:
                            facts.markers.add("reads_password")
        return requests

    @staticmethod
    def _body_facts(fn: Func, requests: set[str], facts: _Handler) -> list[str]:
        """Body reads, password reads, login / write / signature calls; returns the names of
        functions the handler calls (for the one-level login check)."""
        called: list[str] = []
        for node in _walk_body(fn):
            if isinstance(node, ast.Subscript):
                key = node.slice
                if isinstance(key, ast.Constant) and key.value in PASSWORD_FIELDS:
                    facts.markers.add("reads_password")
            elif isinstance(node, ast.Constant) and isinstance(node.value, str):
                if node.value.lower().startswith(SIGNATURE_HEADERS):
                    facts.markers.add("webhook_signature")
            elif isinstance(node, ast.Name) and node.id == "svix":
                facts.markers.add("webhook_signature")
            elif isinstance(node, ast.Call):
                func = node.func
                dotted = dotted_name(func) or ""
                name = final_name(func) or ""
                if isinstance(func, ast.Attribute):
                    if (
                        func.attr in REQUEST_READS
                        and isinstance(func.value, ast.Name)
                        and func.value.id in requests
                    ):
                        facts.body.add(REQUEST_READS[func.attr])
                    if func.attr == "get" and node.args:
                        first = node.args[0]
                        if isinstance(first, ast.Constant) and first.value in PASSWORD_FIELDS:
                            facts.markers.add("reads_password")
                    if func.attr == "verify" and final_name(func.value) == "Webhook":
                        facts.markers.add("webhook_signature")
                if isinstance(func, ast.Name):
                    called.append(func.id)
                if dotted and is_login_call(dotted):
                    facts.login = True
                if name in WRITE_CALLS:
                    facts.write = True
                if name in SIGNATURE_CALLS or dotted == "jwt.decode":
                    facts.markers.add("webhook_signature")
        return called

    def _handler(self, reg: _Reg) -> _Handler:
        facts = _Handler()
        if reg.fn is not None:
            requests = self._param_facts(reg.fn_rel, reg.fn, facts)
            called = self._body_facts(reg.fn, requests, facts)
            helpers = self.corpus.py[reg.fn_rel].functions
            for name in dict.fromkeys(called):
                helper = helpers.get(name)
                if helper is None or helper is reg.fn:
                    continue
                sub = _Handler()
                self._body_facts(helper, set(), sub)
                if sub.login or "reads_password" in sub.markers:
                    facts.login = True
        facts.deps.extend(self._deps_list(reg.rel, reg.deps, "route"))
        for dec in reg.decorators:
            target = dec.func if isinstance(dec, ast.Call) else dec
            if not isinstance(target, ast.Attribute):
                continue
            if target.attr not in ("limit", "shared_limit", "exempt"):
                continue
            base = target.value
            if self._ctor(reg.rel, base) != "Limiter" and not limit_word(dotted_name(base) or ""):
                continue
            if target.attr == "exempt":
                facts.markers.add("exempt")
            elif isinstance(dec, ast.Call):
                marker = f"{dotted_name(base) or 'limiter'}.{target.attr}"
                facts.deps.limit.append(Evidence(marker, "route", "explicit", reg.rel, dec.lineno))
        return facts

    # --- app-level guards and sites --------------------------------------------------------

    def _site(self, kind: str, rel: str, line: int, data: dict) -> None:
        self.sites.append(Site(kind, rel, line, self.app.id, FRAMEWORK, data))

    def _middleware(
        self, app: Key, rel: str, cls: ast.expr | None, call: ast.Call, line: int
    ) -> None:
        """One ``add_middleware(Cls, **kw)`` or ``Middleware(Cls, **kw)`` on ``app``."""
        name = final_name(cls) if cls is not None else None
        module = self.corpus.py[rel]
        if not name:
            return
        if name == "AuthenticationMiddleware":
            self.app_deps[app].auth.append(
                Evidence(f"middleware:{name}", "middleware", "explicit", rel, line)
            )
        elif name in SLOWAPI_MIDDLEWARE:
            self.slowapi_mw[app].append(Evidence(name, "middleware", "explicit", rel, line))
        elif name == "CORSMiddleware":
            self._cors(module, rel, call, line)
        elif name == "SessionMiddleware":
            self._session(module, rel, call, line)
        else:
            found = self._find_ref(rel, cls, self._pick_class)
            if found is None:
                return
            klass = found[2]
            assert isinstance(klass, ast.ClassDef)
            for stmt in klass.body:
                if not isinstance(stmt, ast.FunctionDef | ast.AsyncFunctionDef):
                    continue
                if stmt.name not in ("dispatch", "__call__"):
                    continue
                ev = Evidence(f"middleware:{name}", "middleware", "heuristic", rel, line)
                if self._gate(app, stmt, ev):
                    break

    def _gate(self, app: Key, fn: Func, ev: Evidence) -> bool:
        """Record a middleware body's guard on ``app``: app-wide evidence, or ``unknown`` when
        its rejection depends on the request path (it cannot be scoped to routes)."""
        scope = _gate_scope(fn)
        if scope == "global":
            self.app_deps[app].auth.append(ev)
        elif scope == "unknown":
            self.app_deps[app].unknown = True
        return scope is not None

    def _cors(self, module: PyModule, rel: str, call: ast.Call, line: int) -> None:
        origins = _const(kwarg(call, "allow_origins"), module)
        if isinstance(origins, str):
            origins = [origins]
        if not isinstance(origins, list) or "*" not in origins:
            return
        credentials = _const(kwarg(call, "allow_credentials"), module)
        if credentials is not NOT_CONST and bool(credentials):
            self._site("cors", rel, line, {"mode": "reflect", "credentials": True})
        else:
            self._site("cors", rel, line, {"mode": "star", "credentials": False})

    def _session(self, module: PyModule, rel: str, call: ast.Call, line: int) -> None:
        settings: list[dict] = []
        https = kwarg(call, "https_only")
        if https is None:
            settings.append(
                {
                    "setting": "https_only",
                    "value": None,
                    "expected": True,
                    "line": line,
                    "explicit": False,
                }
            )
        else:
            value = _const(https, module)
            if value is not NOT_CONST and not value:
                settings.append(
                    {
                        "setting": "https_only",
                        "value": value,
                        "expected": True,
                        "line": https.lineno,
                        "explicit": True,
                    }
                )
        if settings:
            dev = rel.rsplit("/", 1)[-1] in DEV_MODULES
            data = {"lib": "starlette", "settings": settings, "dev": dev}
            self._site("cookie_config", rel, settings[0]["line"], data)
        max_age = kwarg(call, "max_age")
        seconds = _const(max_age, module)
        if max_age is not None and type(seconds) in (int, float):
            data = {"setting": "max_age", "seconds": seconds}
            self._site("session_lifetime", rel, max_age.lineno, data)

    def _root_dir_arg(self, rel: str, module: PyModule, node: ast.expr | None) -> bool:
        """``"."`` (or the app root's path), or ``os.path.dirname(__file__)`` /
        ``Path(__file__).parent`` in a file at the app root."""
        value = _const(node, module)
        if isinstance(value, str):
            d = value.replace("\\", "/").strip()
            return d in ("", ".", "./") or (bool(self.root_dir) and d.strip("/") == self.root_dir)
        if node is None or _dir(rel) != self.root_dir:
            return False
        reads_file = any(isinstance(n, ast.Name) and n.id == "__file__" for n in ast.walk(node))
        if not reads_file:
            return False
        if isinstance(node, ast.Call) and final_name(node.func) == "dirname":
            return True
        return isinstance(node, ast.Attribute) and node.attr == "parent"

    def _collect_app_facts(self) -> None:
        apps = {k for k, o in self.objs.items() if o.kind == "app"}
        for key in sorted(apps):
            rel = key[0]
            node = kwarg(self.objs[key].call, "middleware")
            if isinstance(node, ast.List | ast.Tuple):
                for item in node.elts:
                    if isinstance(item, ast.Call) and final_name(item.func) == "Middleware":
                        self._middleware(key, rel, _arg(item, 0, "cls"), item, item.lineno)
        for rel in self.files:
            module = self.corpus.py[rel]
            for call, line in module.assigns.values():
                if final_name(call.func) in DEBUG_CTORS:
                    debug = _const(kwarg(call, "debug"), module)
                    if debug is not NOT_CONST and bool(debug):
                        self._site("debug", rel, line, {"value": True, "source": "ctor"})
            for call in module.calls:
                func = call.func
                if not isinstance(func, ast.Attribute):
                    continue
                target = self._obj(rel, func.value)
                if func.attr == "add_middleware" and target in apps:
                    assert target is not None
                    cls = _arg(call, 0, "middleware_class")
                    self._middleware(target, rel, cls, call, call.lineno)
                elif func.attr == "mount":
                    self._static(rel, module, call)
            for fn in self._functions(rel):
                for dec in fn.decorator_list:
                    if not isinstance(dec, ast.Call) or not isinstance(dec.func, ast.Attribute):
                        continue
                    target = self._obj(rel, dec.func.value)
                    if (
                        dec.func.attr == "middleware"
                        and target in apps
                        and _const(_arg(dec, 0, "middleware_type"), module) == "http"
                    ):
                        assert target is not None
                        marker = f"middleware:{fn.name}"
                        ev = Evidence(marker, "middleware", "heuristic", rel, dec.lineno)
                        self._gate(target, fn, ev)
            self._bind_all(rel, module)
            self._limiter_imports(rel, module)
        self._global_limiter()

    def _static(self, rel: str, module: PyModule, call: ast.Call) -> None:
        target = _arg(call, 1, "app")
        if not isinstance(target, ast.Call) or final_name(target.func) != "StaticFiles":
            return
        if not self._root_dir_arg(rel, module, _arg(target, 0, "directory")):
            return
        mount = _const(_arg(call, 0, "path"), module)
        data = {"mount": mount if isinstance(mount, str) else None, "reason": "root_dir"}
        self._site("static", rel, call.lineno, data)

    def _bind_all(self, rel: str, module: PyModule) -> None:
        imported = module.imports.get("run")
        run_is_uvicorn = imported is not None and imported.module == "uvicorn"
        for node in ast.walk(module.tree):
            if not isinstance(node, ast.Call):
                continue
            dotted = dotted_name(node.func)
            if dotted != "uvicorn.run" and not (dotted == "run" and run_is_uvicorn):
                continue
            host = _const(kwarg(node, "host"), module)
            if host in BIND_ALL_HOSTS:
                self._site("bind_all", rel, node.lineno, {"host": host, "call": "uvicorn.run"})

    def _limiter_imports(self, rel: str, module: PyModule) -> None:
        lines: dict[str, int] = {}
        for node in ast.walk(module.tree):
            if isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                tops = [node.module.split(".", 1)[0]]
            elif isinstance(node, ast.Import):
                tops = [alias.name.split(".", 1)[0] for alias in node.names]
            else:
                continue
            for top in tops:
                if top in LIMITER_LIBS:
                    lines[top] = min(lines.get(top, node.lineno), node.lineno)
        for lib in LIMITER_LIBS:
            if lib in lines and lib not in self.limiter_libs:
                self.limiter_libs.append(lib)
                self._site("limiter_import", rel, lines[lib], {"lib": lib})

    def _global_limiter(self) -> None:
        """slowapi's middleware added **and** a ``Limiter(default_limits=…)``: a global
        limit on each app that added the middleware."""
        if not any(self.slowapi_mw.values()):
            return
        found = self._default_limiter()
        if found is None:
            return
        for app in sorted(self.slowapi_mw):
            if self.slowapi_mw[app]:
                self.app_deps[app].limit.append(self.slowapi_mw[app][0])
                self.app_deps[app].limit.append(found)

    def _default_limiter(self) -> Evidence | None:
        for rel in self.files:
            module = self.corpus.py[rel]
            for call, line in module.assigns.values():
                if final_name(call.func) != "Limiter":
                    continue
                for name in ("default_limits", "application_limits"):
                    node = kwarg(call, name)
                    if node is None or _const(node, module) in ([], ()):
                        continue
                    return Evidence(f"Limiter({name})", "app", "explicit", rel, line)
        return None

    def _app_level(self, mount: _Mount) -> _Deps:
        """The app-level guards and limits that cover a mount: its own app's only. A mount
        with no known app (unmounted, or included from an unresolved parent) has none, and
        its auth is ``unknown`` when some app in the root has an app-wide guard."""
        if mount.app is not None:
            return self.app_deps.get(mount.app, _Deps())
        guarded = any(d.auth or d.unknown for d in self.app_deps.values())
        return _Deps(unknown=guarded)

    # --- routes ----------------------------------------------------------------------------

    def _routes(self, regs: list[_Reg]) -> list[Route]:
        routes: list[Route] = []
        seen: dict[tuple, Route] = {}
        for reg in regs:
            facts = self._handler(reg)
            exempt = "exempt" in facts.markers
            markers = facts.markers - {"exempt"}
            body = [b for b in BODY_KINDS if b in facts.body]
            for mount in self.mounts.get(reg.obj, []):
                if reg.path is None:
                    path, status = _extend(mount.prefix, mount.status, None)
                else:
                    path, status = join_paths(mount.prefix, reg.path), mount.status
                path = fastapi_path(path)
                ident = (reg.rel, reg.line, path, status, tuple(reg.methods))
                app_level = self._app_level(mount)
                unknown = facts.deps.unknown or mount.deps.unknown or app_level.unknown
                auth = resolve_auth(
                    facts.deps.auth,
                    mount.deps.auth,
                    app_level.auth,
                    unknown=unknown,
                    edge=self.edge.auth,
                )
                limit = resolve_limit(
                    facts.deps.limit,
                    mount.deps.limit,
                    app_level.limit,
                    exempt=exempt,
                    edge=self.edge.limit,
                )
                unapplied = self.limiter_libs and not exempt and limit.state in ("none", "edge")
                prior = seen.get(ident)
                if prior is not None:
                    # One router mounted the same way by several apps: one route, and the
                    # weakest auth and limit across those mounts, whichever sorts first.
                    if _AUTH_RANK[auth.state] < _AUTH_RANK[prior.auth.state]:
                        prior.auth = auth
                    if _LIMIT_RANK[limit.state] < _LIMIT_RANK[prior.rate_limit.state]:
                        prior.rate_limit = limit
                    if unapplied:
                        prior.markers.add("limiter_unapplied")
                    continue
                route_markers = set(markers)
                if unapplied:
                    route_markers.add("limiter_unapplied")
                same_file = reg.fn is not None and reg.fn_rel == reg.rel
                handler_line = reg.fn.lineno if same_file and reg.fn else None
                routes.append(
                    make_route(
                        self.app,
                        kind=reg.kind,
                        methods=reg.methods,
                        path=path,
                        path_status=status,
                        handler=reg.handler,
                        file=reg.rel,
                        line=reg.line,
                        handler_line=handler_line if handler_line != reg.line else None,
                        auth=auth,
                        rate_limit=limit,
                        csrf=State("unknown"),
                        body=body,
                        write_marker=facts.write,
                        login_handler=facts.login or "reads_password" in markers,
                        markers=route_markers,
                        via_import=reg.via_import or mount.via_import,
                    )
                )
                seen[ident] = routes[-1]
        routes.sort(key=lambda r: (r.file, r.line, r.path))
        return routes

    def run(self) -> AdapterResult:
        self._collect_objects()
        self._collect_includes()
        self._build_mounts()
        self._collect_app_facts()
        routes = self._routes(self._collect_registrations())
        self.app.routes = len(routes)
        apps = sorted(self.app_deps)
        self.app.guards = cap_evidence([e for k in apps for e in self.app_deps[k].auth])
        self.app.limiters = cap_evidence([e for k in apps for e in self.app_deps[k].limit])
        self.sites.sort(key=lambda s: (s.file, s.line, s.kind))
        return AdapterResult(app=self.app, routes=routes, sites=self.sites)


def adapt(root: AppRoot, corpus: Corpus, edge: Edge) -> AdapterResult:
    """Routes, app-level guards and limiters, and settings sites of one FastAPI app root."""
    return _Adapter(root, corpus, edge).run()
