"""Flask and Quart routes, guards, limiters, CSRF state and settings sites (spec §5.2, §5.3.1).

Every parsed module under the app root is read from its ``ast`` tree (never imported or run).
Names are resolved through ``import`` statements with ``resolve_module`` (at most
``IMPORT_HOPS`` re-exports), so a blueprint defined in ``views.py`` and registered in
``app.py`` is found. Apps built inside a factory function (``def create_app(): app =
Flask(...)``) are read from that function's body as well as the module's.
"""

from __future__ import annotations

import ast
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field

from app.analyzers.classify import PASSWORD_FIELDS, WRITE_CALLS, is_login_call
from app.analyzers.corpus import Corpus
from app.analyzers.detect import AppRoot
from app.analyzers.guards import Edge, auth_word, limit_word, resolve_auth, resolve_limit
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
from app.analyzers.paths import UNKNOWN_PREFIX, flask_path, join_paths
from app.analyzers.pyfacts import Imported, dotted_name, final_name, kwarg, resolve_module
from app.analyzers.routes import AdapterResult, make_route
from app.analyzers.textutil import NOT_CONST, const_value

APP_CTORS = frozenset({"Flask", "Quart"})
# Decorator verbs on an app or blueprint; ``route`` reads ``methods=``.
ROUTE_VERBS = {
    "route": None,
    "get": "GET",
    "post": "POST",
    "put": "PUT",
    "patch": "PATCH",
    "delete": "DELETE",
    "websocket": "GET",
}
VIEW_METHODS = ("get", "post", "put", "patch", "delete")
EXPLICIT_DECORATORS = frozenset(
    {
        "login_required",
        "jwt_required",
        "fresh_jwt_required",
        "auth_required",
        "token_required",
        "roles_required",
        "roles_accepted",
        "permission_required",
        "admin_required",
        "requires_auth",
    }
)
EXPLICIT_CALLS = frozenset({"verify_jwt_in_request"})
LIMIT_DECORATORS = frozenset({"limit", "shared_limit"})
GLOBAL_LIMIT_KWARGS = ("default_limits", "application_limits")
GLOBAL_LIMIT_CONFIG = ("RATELIMIT_DEFAULT", "RATELIMIT_APPLICATION")
DENY_STATUS = frozenset({401, 403})
DENY_RAISES = frozenset({"Unauthorized", "Forbidden"})
# Reads that make a before_request guard branch on which route is being served.
GUARD_ROUTE_READS = frozenset(
    {
        "request.endpoint",
        "request.path",
        "request.full_path",
        "request.url",
        "request.base_url",
        "request.url_rule",
        "request.blueprint",
        "request.view_args",
    }
)
# An ``if`` test reading one of these, with a denial inside, is the ``session_check`` marker.
SESSION_TEST_ATTRS = frozenset({"request.cookies", "request.headers", "g.user"})
SESSION_TEST_NAMES = frozenset({"session", "current_user"})
BODY_ATTRS = {
    "request.form": "form",
    "request.json": "json",
    "request.get_json": "json",
    "request.files": "multipart",
    "request.data": "raw",
    "request.get_data": "raw",
    "request.args": "query",
}
SIGNATURE_CALLS = frozenset(
    {"construct_event", "constructEvent", "compare_digest", "timingSafeEqual", "createHmac"}
)
SIGNATURE_HEADERS = ("x-hub-signature", "stripe-signature")
DEV_MODULES = frozenset({"dev.py", "local.py", "development.py"})
ALL_INTERFACES = ("0.0.0.0", "::")
FLASK_LIBS = frozenset({"flask", "quart", "werkzeug"})
TIMEDELTA_UNITS = {"weeks": 604_800, "days": 86_400, "hours": 3_600, "minutes": 60, "seconds": 1}
TIMEDELTA_POSITIONAL = ("days", "seconds")
MAX_CHAINS = 8
# Network clients from the standard library (and paramiko): `ftp.login(user, password)` on one
# of these logs the handler in to another server, so it is never evidence that the route
# checks its own caller.
OUTBOUND_CLIENTS = frozenset(
    {
        "FTP",
        "FTP_TLS",
        "SMTP",
        "SMTP_SSL",
        "LMTP",
        "IMAP4",
        "IMAP4_SSL",
        "POP3",
        "POP3_SSL",
        "Telnet",
        "SSHClient",
    }
)
FACTORY_HOPS = 1


# --- small AST helpers --------------------------------------------------------------------


def _walk(body: Iterable[ast.stmt], dev: bool = False) -> Iterator[tuple[ast.stmt, bool]]:
    """Statements of a block in source order, descending into ``if`` / ``try`` / ``with`` /
    loops but not into function or class bodies; the flag says the statement sits under an
    ``if DEBUG:`` test."""
    stack = [(s, dev) for s in reversed(list(body))]
    while stack:
        stmt, flag = stack.pop()
        yield stmt, flag
        kids: list[tuple[ast.stmt, bool]] = []
        if isinstance(stmt, ast.If):
            inner = flag or _is_debug_test(stmt.test)
            kids = [(s, inner) for s in stmt.body] + [(s, flag) for s in stmt.orelse]
        elif isinstance(stmt, ast.Try | ast.TryStar):
            blocks = [stmt.body, *(h.body for h in stmt.handlers), stmt.orelse, stmt.finalbody]
            kids = [(s, flag) for block in blocks for s in block]
        elif isinstance(stmt, ast.With | ast.AsyncWith):
            kids = [(s, flag) for s in stmt.body]
        elif isinstance(stmt, ast.For | ast.AsyncFor | ast.While):
            kids = [(s, flag) for s in [*stmt.body, *stmt.orelse]]
        stack.extend(reversed(kids))


def _is_debug_test(test: ast.expr) -> bool:
    if isinstance(test, ast.Name):
        return test.id == "DEBUG"
    if isinstance(test, ast.Attribute):
        return test.attr in ("DEBUG", "debug")
    if isinstance(test, ast.Subscript):
        return isinstance(test.slice, ast.Constant) and test.slice.value == "DEBUG"
    return False


def _nodes(stmts: Iterable[ast.AST]) -> Iterator[ast.AST]:
    for stmt in stmts:
        yield from ast.walk(stmt)


def _const_str(node: ast.AST | None, env: dict) -> str | None:
    if node is None:
        return None
    value = const_value(node, env)
    return value if isinstance(value, str) else None


def _arg(call: ast.Call, index: int, name: str) -> ast.expr | None:
    """Positional argument ``index`` or keyword ``name``."""
    if len(call.args) > index and not isinstance(call.args[index], ast.Starred):
        return call.args[index]
    return kwarg(call, name)


def _unawait(node: ast.AST) -> ast.AST:
    return node.value if isinstance(node, ast.Await) else node


def _const_int(node: ast.AST) -> int | None:
    if isinstance(node, ast.Constant) and type(node.value) is int:
        return node.value
    return None


def _denies(stmts: Iterable[ast.AST]) -> bool:
    """``abort(401|403)``, ``redirect(...login...)``, ``return …, 401|403`` or ``raise
    Unauthorized/Forbidden`` somewhere in the statements."""
    for node in _nodes(stmts):
        if isinstance(node, ast.Call):
            fin = final_name(node.func)
            if fin == "abort" and node.args and _const_int(node.args[0]) in DENY_STATUS:
                return True
            if fin == "redirect" and _mentions_login(node):
                return True
        elif isinstance(node, ast.Return) and isinstance(node.value, ast.Tuple):
            if any(_const_int(elt) in DENY_STATUS for elt in node.value.elts):
                return True
        elif isinstance(node, ast.Raise) and node.exc is not None:
            if final_name(node.exc) in DENY_RAISES:
                return True
    return False


def _mentions_login(call: ast.Call) -> bool:
    for node in _nodes([*call.args, *(k.value for k in call.keywords)]):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            if "login" in node.value.lower():
                return True
    return False


def _test_tags(test: ast.expr) -> set[str]:
    """``explicit`` when the test reads ``current_user.is_authenticated``; ``session`` when it
    reads the session, cookies, headers, ``g.user`` or ``current_user``."""
    tags: set[str] = set()
    for node in ast.walk(test):
        if isinstance(node, ast.Attribute):
            dotted = dotted_name(node)
            if dotted == "current_user.is_authenticated":
                tags.add("explicit")
            if dotted in SESSION_TEST_ATTRS:
                tags.add("session")
        elif isinstance(node, ast.Name) and node.id in SESSION_TEST_NAMES:
            tags.add("session")
    return tags


def _methods_of(node: ast.expr | None, env: dict) -> list[str] | None:
    """A literal ``methods=[...]`` → upper-case methods in ``METHODS`` order; None when the
    value cannot be read."""
    value = const_value(node, env) if node is not None else NOT_CONST
    if not isinstance(value, list) or not all(isinstance(m, str) for m in value):
        return None
    wanted = {m.upper() for m in value}
    return [m for m in METHODS if m in wanted] or None


def _base(rel: str) -> str:
    return rel.rsplit("/", 1)[-1]


def _dir(rel: str) -> str:
    return rel.rsplit("/", 1)[0] if "/" in rel else "."


def _falsy(value: object) -> bool:
    return isinstance(value, bool | int | str | type(None)) and not value


# --- records ------------------------------------------------------------------------------


@dataclass(frozen=True)
class _Ref:
    """What a name refers to: ``app`` (a Flask / Quart app of this root), ``bp``,
    ``limiter``, ``csrf``, ``session`` (flask_session), ``cors``, ``func``, ``class``,
    ``module`` (an upload file) or ``ext`` (a library name, ``rel`` = module)."""

    kind: str
    rel: str
    name: str


@dataclass(frozen=True, order=True)
class _AppKey:
    """One ``Flask()`` / ``Quart()`` app of the root: the module it is built in and its
    variable (``create_app().app`` for an app built inside a factory function). Guards,
    config, limiters and CSRF are kept per app key (spec §5.2: a ``@X.before_request`` guard
    applies to X's routes)."""

    rel: str
    name: str


@dataclass(frozen=True)
class _AppsOf:
    """The apps that register blueprint ``bp`` (where its ``before_app_request`` applies)."""

    bp: tuple[str, str]


@dataclass
class _LimitSrc:
    """One ``Limiter``: its default-limit evidence and the apps it is bound to (``Limiter(
    app=…)``, ``limiter.init_app(app)``). ``unscoped``: bound to an app the adapter cannot
    name, so its limits count for every app (a limit never produces a finding)."""

    evidence: list[Evidence] = field(default_factory=list)
    apps: set[_AppKey] = field(default_factory=set)
    unscoped: bool = False


@dataclass
class _Level:
    """App-level state a route reads: its app's guards (plus ``unknown`` when a guard cannot
    be scoped to it), global limits, body limit and CSRF state."""

    guards: list[_Guard]
    unknown: bool
    limits: list[Evidence]
    body_limit: str | None
    csrf_off: Evidence | None
    csrf_protect: Evidence | None
    csrf_mixed: bool = False


@dataclass(frozen=True)
class _Lazy:
    """``NAME = factory()``: the app when ``factory`` builds ours."""

    call: ast.Call


@dataclass
class _Scope:
    rel: str
    body: list[ast.stmt]
    env: dict  # folded module constants
    parent: _Scope | None = None
    names: dict[str, object] = field(default_factory=dict)  # _Ref | Imported | _Lazy
    defs: dict[str, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef] = field(
        default_factory=dict
    )
    factory: str | None = None  # the app factory function this scope is the body of


@dataclass
class _Blueprint:
    name: str | None
    prefix: str | None  # None = not readable; "" = none
    line: int


@dataclass(frozen=True)
class _Mount:
    parent: object  # _AppKey | (rel, var)
    prefix: str | None
    via_import: bool


@dataclass(frozen=True)
class _Guard:
    evidence: Evidence
    exempt: frozenset[str]
    unknown: bool


@dataclass
class _Reg:
    owner: object  # _AppKey | (rel, var)
    kind: str
    rel: str
    line: int
    rule: str | None
    methods: list[str]
    handler: str | None
    endpoint: str | None
    handler_line: int | None
    funcs: list[ast.FunctionDef | ast.AsyncFunctionDef]
    decorators: list[ast.expr]
    scope: _Scope | None  # where the handler and its decorators are written
    node_ids: tuple[int, ...] = ()  # the handler's def / class nodes


# A settings unit: (module rel, class name), or (module rel, None) for the whole module.
_Unit = tuple[str, str | None]
SETTINGS_MODULE_DEPTH = 1  # a module has no bases to follow


@dataclass
class _Cfg:
    key: str
    node: ast.expr
    value: object
    rel: str
    line: int
    dev: bool


@dataclass
class _Facts:
    explicit: list[Evidence] = field(default_factory=list)
    heuristic: list[Evidence] = field(default_factory=list)
    body: set[str] = field(default_factory=set)
    password: bool = False
    login_call: bool = False
    write: bool = False
    session_writes: list[int] = field(default_factory=list)
    session_clears: list[int] = field(default_factory=list)
    auth_header: bool = False
    session_read: bool = False
    signature: bool = False


@dataclass(frozen=True)
class _Chain:
    prefixes: tuple[str | None, ...]
    names: tuple[str | None, ...]
    bps: tuple[tuple[str, str], ...]
    via_import: bool
    app: _AppKey | None = None  # None: an unmounted blueprint


# --- the adapter --------------------------------------------------------------------------


class _Flask:
    def __init__(self, root: AppRoot, corpus: Corpus, edge: Edge) -> None:
        self.root = root
        self.corpus = corpus
        self.edge = edge
        self.app = App(
            id=app_id_for(root.framework, root.root),
            framework=root.framework,
            root=root.root,
            entry_file=root.entry_file,
            entry_line=root.entry_line,
        )
        self.known = frozenset(corpus.py)
        self._root_dir = "." if root.root in ("", ".") else root.root.strip("/")
        self.scopes: dict[str, _Scope] = {}
        self.factories: set[_Ref] = set()
        self.def_scope: dict[_Ref, _Scope] = {}
        self.bps: dict[tuple[str, str], _Blueprint] = {}
        self.mounts: dict[tuple[str, str], list[_Mount]] = {}
        self.regs: list[_Reg] = []
        self.apps: set[_AppKey] = set()
        self.factory_apps: dict[_Ref, str] = {}  # factory function -> its app's key name
        self.app_guards: dict[_AppKey, list[_Guard]] = {}
        self.bp_app_guards: dict[tuple[str, str], list[_Guard]] = {}  # before_app_request
        self.bp_guards: dict[tuple[str, str], list[_Guard]] = {}
        self.bp_limits: dict[tuple[str, str], list[Evidence]] = {}
        self.bp_limit_exempt: set[tuple[str, str]] = set()
        self.bp_csrf_exempt: set[tuple[str, str]] = set()
        self.csrf_exempt_funcs: set[int] = set()
        self.limiters: dict[object, _LimitSrc] = {}  # limiter _Ref (or call id) -> source
        self.limiter_seen = False
        self.limiter_import: tuple[str, int] | None = None
        self.csrf_protect: dict[_AppKey, Evidence] = {}
        self.session_ext = False
        # Config writes per app in source order: a direct write, or a load of a settings
        # unit (a module or a class, with the include depth it is read to). ``_config`` folds
        # one app's log into its final key -> entry map once.
        self._cfg_log: dict[_AppKey, list[_Cfg | tuple[_Scope, _Unit, int]]] = {}
        self._units: dict[_Unit, tuple[list[_Cfg], list[str]] | None] = {}
        self._config_maps: dict[_AppKey, dict[str, _Cfg]] = {}
        self._levels: dict[_AppKey | None, _Level] = {}
        self.debug_attrs: list[tuple[_AppKey, str, int]] = []
        self.runs: list[tuple[_AppKey, str, int, ast.Call, dict]] = []
        self.sites: list[Site] = []
        self._memo: dict[tuple[int, str, int], _Ref | None] = {}
        self._chain_memo: dict[tuple[tuple[str, str], int], list[_Chain]] = {}
        # (blueprint, depth) whose chain list is not every way it reaches an app: a mount
        # past the depth, a mount on an unresolved receiver, or the MAX_CHAINS cap
        # (``_bp_apps`` then cannot name its apps).
        self._chain_cut: set[tuple[tuple[str, str], int]] = set()
        # Blueprints registered on a receiver the adapter cannot resolve (a loop variable, a
        # conditional pick): that mount may be any app, so their app set is never complete.
        self._loose_mounts: set[tuple[str, str]] = set()
        # Receivers (an app, a blueprint; None: a receiver it cannot resolve either) of a
        # ``register_blueprint`` whose argument does not resolve: that mount may be any
        # blueprint, so an app it reaches may hold any app-wide blueprint guard.
        self._opaque_mounts: set[object] = set()
        self._facts_memo: dict[tuple[int, ...], _Facts] = {}

    # -- modules and scopes

    def _modules(self) -> list[str]:
        """Parsed modules under the root, minus the directories of nested app roots: a module
        below the root directory that builds its own ``Flask()`` is the entry of another app
        root (``detect``), which the analyzer adapts separately. Every app built in the root
        directory itself is this root's app (``detect`` folds them into one root)."""
        rels = [rel for rel in self.corpus.under(self.root.root) if rel in self.corpus.py]
        nested: set[str] = set()
        for rel in rels:
            here = _dir(rel)
            if here == self._root_dir or rel == self.root.entry_file:
                continue
            if any(_is_app_assign(n) for n in ast.walk(self.corpus.py[rel].tree)):
                nested.add(here)
        return [
            rel
            for rel in rels
            if not any(_dir(rel) == d or rel.startswith(d + "/") for d in nested)
        ]

    def build(self) -> AdapterResult:
        entry = self.corpus.py.get(self.root.entry_file)
        if entry is None:
            return AdapterResult(self.app, [], [])
        for rel in self._modules():
            module = self.corpus.py[rel]
            self.scopes[rel] = _Scope(rel, list(module.tree.body), dict(module.consts))
        order = [self.root.entry_file] + sorted(r for r in self.scopes if r != self.root.entry_file)
        if self.root.entry_file not in self.scopes:
            return AdapterResult(self.app, [], [])
        for rel in order:
            self._bind(self.scopes[rel])
        factories: dict[str, list[_Scope]] = {}
        for rel in order:
            if _dir(rel) == self._root_dir:
                factories[rel] = self._factory_scopes(self.scopes[rel])
        self._memo.clear()  # lookups made while binding may predate later bindings
        for rel in order:
            for scope in [self.scopes[rel], *factories.get(rel, [])]:
                self._events(scope)
        for rel in order:
            self._sweep(self.scopes[rel])
        routes = self._routes()
        self._config_sites()
        self._run_sites()
        if self.limiter_import is not None:
            rel, line = self.limiter_import
            self._site("limiter_import", rel, line, {"lib": "flask_limiter"})
        self.app.routes = len(routes)
        guards = [*self.app_guards.values(), *self.bp_app_guards.values()]
        self.app.guards = cap_evidence(g.evidence for gs in guards for g in gs if not g.unknown)
        self.app.limiters = cap_evidence(
            [
                *(ev for src in self.limiters.values() for ev in src.evidence),
                *(ev for a in sorted(self.apps) for ev in self._config_limits(a)),
            ]
        )
        self.app.csrf_global = self._csrf_global()
        return AdapterResult(self.app, routes, self.sites)

    def _factory_scopes(self, module: _Scope) -> list[_Scope]:
        """Bodies of the module's functions that build an app (``def create_app(): app =
        Flask(...)``), as scopes nested in the module's."""
        out: list[_Scope] = []
        for stmt, _dev in _walk(module.body):
            if not isinstance(stmt, ast.FunctionDef | ast.AsyncFunctionDef):
                continue
            if any(_is_app_assign(s) for s, _ in _walk(stmt.body)):
                sub = _Scope(module.rel, list(stmt.body), module.env, module, factory=stmt.name)
                self._bind(sub)
                out.append(sub)
                ref = _Ref("func", module.rel, stmt.name)
                self.factories.add(ref)
                # An app the factory builds under a name the adapter does not bind (``self.app
                # = Flask()``) is still one app, distinct from the module's own.
                name = self.factory_apps.setdefault(ref, f"{stmt.name}()")
                self.apps.add(_AppKey(module.rel, name))
        return out

    def _bind(self, scope: _Scope) -> None:
        """Names bound in the scope: imports, constructor assignments, defs."""
        for stmt, _dev in _walk(scope.body):
            if isinstance(stmt, ast.Import):
                for alias in stmt.names:
                    if alias.asname:
                        scope.names[alias.asname] = Imported(alias.name, None, 0)
                    else:
                        top = alias.name.split(".", 1)[0]
                        scope.names[top] = Imported(top, None, 0)
            elif isinstance(stmt, ast.ImportFrom):
                for alias in stmt.names:
                    if alias.name != "*":
                        scope.names[alias.asname or alias.name] = Imported(
                            stmt.module or "", alias.name, stmt.level
                        )
            elif isinstance(stmt, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
                kind = "class" if isinstance(stmt, ast.ClassDef) else "func"
                ref = _Ref(kind, scope.rel, stmt.name)
                scope.names[stmt.name] = ref
                scope.defs[stmt.name] = stmt
                self.def_scope.setdefault(ref, scope)
            elif isinstance(stmt, ast.Assign | ast.AnnAssign) and stmt.value is not None:
                targets = stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]
                for target in targets:
                    if isinstance(target, ast.Name):
                        self._bind_value(scope, target.id, stmt.value)

    def _bind_value(self, scope: _Scope, name: str, value: ast.expr) -> None:
        scope.names.pop(name, None)
        if not isinstance(value, ast.Call):
            return
        fin = final_name(value.func)
        if fin in APP_CTORS:
            key = f"{scope.factory}().{name}" if scope.factory else name
            scope.names[name] = _Ref("app", scope.rel, key)
            self.apps.add(_AppKey(scope.rel, key))
            if scope.factory:
                self.factory_apps.setdefault(_Ref("func", scope.rel, scope.factory), key)
        elif fin == "Blueprint":
            key = (scope.rel, name)
            self.bps[key] = _Blueprint(
                name=_const_str(_arg(value, 0, "name"), scope.env),
                prefix=self._prefix_of(kwarg(value, "url_prefix"), scope.env, absent=""),
                line=value.lineno,
            )
            scope.names[name] = _Ref("bp", scope.rel, name)
        elif fin == "Limiter":
            scope.names[name] = _Ref("limiter", scope.rel, name)
        elif fin == "CSRFProtect":
            scope.names[name] = _Ref("csrf", scope.rel, name)
        elif fin == "Session" and self._from_lib(scope, value.func, "flask_session"):
            scope.names[name] = _Ref("session", scope.rel, name)
        else:
            scope.names[name] = _Lazy(value)

    @staticmethod
    def _prefix_of(node: ast.expr | None, env: dict, *, absent: str | None) -> str | None:
        if node is None:
            return absent
        value = const_value(node, env)
        if value is None:
            return absent
        return value if isinstance(value, str) else None

    def _from_lib(self, scope: _Scope, func: ast.expr, lib: str) -> bool:
        ref = self.ref(scope, func)
        return ref is not None and ref.kind == "ext" and ref.rel.split(".", 1)[0] == lib

    # -- name resolution

    def ref(self, scope: _Scope, node: ast.AST, hops: int = IMPORT_HOPS) -> _Ref | None:
        if isinstance(node, ast.Name):
            return self._lookup(scope, node.id, hops)
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
            base = self._lookup(scope, node.value.id, hops)
            if base is None:
                return None
            if base.kind == "module" and base.rel in self.scopes:
                return self._lookup(self.scopes[base.rel], node.attr, hops - 1)
            if base.kind == "ext":
                module = f"{base.rel}.{base.name}" if base.name else base.rel
                return _Ref("ext", module, node.attr)
        return None

    def _lookup(self, scope: _Scope, name: str, hops: int) -> _Ref | None:
        key = (id(scope), name, hops)
        if key in self._memo:
            return self._memo[key]
        self._memo[key] = None  # cycle guard
        bound = scope.names.get(name)
        if bound is None and scope.parent is not None:
            bound = scope.parent.names.get(name)
        out: _Ref | None = None
        if isinstance(bound, _Ref):
            out = bound
        elif isinstance(bound, Imported):
            out = self._follow(scope.rel, bound, hops)
        elif isinstance(bound, _Lazy) and hops > 0:
            func = self.ref(scope, bound.call.func, hops - FACTORY_HOPS)
            if func is not None and func in self.factories:
                out = _Ref("app", func.rel, self.factory_apps[func])
        self._memo[key] = out
        return out

    def _follow(self, rel: str, imp: Imported, hops: int) -> _Ref | None:
        if hops <= 0:
            return None
        target = resolve_module(
            imp.module, rel, level=imp.level, app_root=self.root.root, known=self.known
        )
        if imp.name is None:
            if target is None:
                return _Ref("ext", imp.module, "")
            return _Ref("module", target, "")
        if target is not None and target in self.scopes:
            found = self._lookup(self.scopes[target], imp.name, hops - 1)
            if found is not None:
                return found
        submodule = f"{imp.module}.{imp.name}" if imp.module else imp.name
        sub = resolve_module(
            submodule, rel, level=imp.level, app_root=self.root.root, known=self.known
        )
        if sub is not None:
            return _Ref("module", sub, "")
        if target is None:
            return _Ref("ext", imp.module, imp.name)
        return None

    def _owner(self, ref: _Ref | None) -> object | None:
        """An ``_AppKey``, a blueprint key, or None."""
        if ref is None:
            return None
        if ref.kind == "app":
            return _AppKey(ref.rel, ref.name)
        if ref.kind == "bp" and (ref.rel, ref.name) in self.bps:
            return (ref.rel, ref.name)
        return None

    def _is_limiter(self, scope: _Scope, node: ast.expr) -> bool:
        ref = self.ref(scope, node)
        if ref is not None and ref.kind == "limiter":
            return True
        dotted = dotted_name(node)
        return dotted is not None and limit_word(dotted)

    # -- statements

    def _events(self, scope: _Scope) -> None:
        for stmt, dev in _walk(scope.body):
            if isinstance(stmt, ast.FunctionDef | ast.AsyncFunctionDef):
                self._function(scope, stmt)
            elif isinstance(stmt, ast.Import | ast.ImportFrom):
                self._import(scope, stmt)
            elif isinstance(stmt, ast.Assign | ast.AnnAssign) and stmt.value is not None:
                targets = stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]
                for target in targets:
                    self._assign(scope, target, stmt.value, stmt.lineno, dev)
                if isinstance(stmt.value, ast.Call):
                    names = [t.id for t in targets if isinstance(t, ast.Name)]
                    self._call(scope, stmt.value, dev, names[0] if names else None)
            elif isinstance(stmt, ast.Expr):
                value = _unawait(stmt.value)
                if isinstance(value, ast.Call):
                    self._call(scope, value, dev)

    def _import(self, scope: _Scope, stmt: ast.Import | ast.ImportFrom) -> None:
        if isinstance(stmt, ast.Import):
            modules = [alias.name for alias in stmt.names]
        else:
            modules = [] if stmt.level else [stmt.module or ""]
        if any(m.split(".", 1)[0] == "flask_limiter" for m in modules):
            self.limiter_seen = True
            hit = (scope.rel, stmt.lineno)
            if self.limiter_import is None or hit < self.limiter_import:
                self.limiter_import = hit

    def _function(self, scope: _Scope, func: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        routes: list[tuple[object, str, ast.Call]] = []
        guards: list[tuple[object, int]] = []
        others: list[ast.expr] = []
        csrf_exempt = False
        for dec in func.decorator_list:
            target = dec.func if isinstance(dec, ast.Call) else dec
            if isinstance(target, ast.Attribute):
                ref = self.ref(scope, target.value)
                owner = self._owner(ref)
                if owner is not None:
                    if isinstance(dec, ast.Call) and target.attr in ROUTE_VERBS:
                        routes.append((owner, target.attr, dec))
                    elif target.attr == "before_request":
                        guards.append((owner, dec.lineno))
                    elif target.attr == "before_app_request":
                        guards.append((_app_target(owner), dec.lineno))
                    continue
                if ref is not None and ref.kind == "csrf" and target.attr == "exempt":
                    csrf_exempt = True
                    continue
            others.append(dec)
        if csrf_exempt:
            self.csrf_exempt_funcs.add(id(func))
        for owner, line in guards:
            self._guard(scope, owner, func, line)
        first = func.decorator_list[0].lineno if func.decorator_list else func.lineno
        for owner, verb, call in routes:
            fixed = ROUTE_VERBS[verb]
            methods = [fixed] if fixed else (_methods_of(kwarg(call, "methods"), scope.env))
            if methods is None:
                methods = ["GET"] if kwarg(call, "methods") is None else ["*"]
            endpoint = _const_str(kwarg(call, "endpoint"), scope.env) or func.name
            self.regs.append(
                _Reg(
                    owner=owner,
                    kind="websocket" if verb == "websocket" else "route",
                    rel=scope.rel,
                    line=first,
                    rule=_const_str(_arg(call, 0, "rule"), scope.env),
                    methods=methods,
                    handler=func.name,
                    endpoint=endpoint,
                    handler_line=func.lineno,
                    funcs=[func],
                    decorators=others,
                    scope=scope,
                    node_ids=(id(func),),
                )
            )

    def _assign(self, scope: _Scope, target: ast.expr, value: ast.expr, line: int, dev: bool):
        if isinstance(target, ast.Subscript) and isinstance(target.value, ast.Attribute):
            holder = target.value
            app = self._owner(self.ref(scope, holder.value))
            if holder.attr == "config" and isinstance(app, _AppKey):
                key = _const_str(target.slice, scope.env)
                if key is not None:
                    self._cfg(app, scope, key, value, line, dev)
        elif isinstance(target, ast.Attribute):
            app = self._owner(self.ref(scope, target.value))
            if not isinstance(app, _AppKey):
                return
            if target.attr == "debug" and const_value(value, scope.env) is True:
                self.debug_attrs.append((app, scope.rel, line))
            elif target.attr == "permanent_session_lifetime":
                self._cfg(app, scope, "PERMANENT_SESSION_LIFETIME", value, line, dev)

    def _cfg(
        self, app: _AppKey, scope: _Scope, key: str, node: ast.expr, line: int, dev: bool
    ) -> None:
        self._cfg_log.setdefault(app, []).append(self._entry(scope, key, node, line, dev))
        self._config_maps.pop(app, None)

    @staticmethod
    def _entry(scope: _Scope, key: str, node: ast.expr, line: int, dev: bool) -> _Cfg:
        dev = dev or _base(scope.rel) in DEV_MODULES
        return _Cfg(key, node, const_value(node, scope.env), scope.rel, line, dev)

    def _call(self, scope: _Scope, call: ast.Call, dev: bool, target: str | None = None) -> None:
        func = call.func
        fin = final_name(func)
        if isinstance(func, ast.Attribute):
            self._method_call(scope, call, func, dev)
        elif isinstance(func, ast.Call) and isinstance(func.func, ast.Attribute):
            # limiter.limit("…")(bp) / csrf.exempt(bp) style registrations on a blueprint
            inner = func.func
            if inner.attr in LIMIT_DECORATORS and self._is_limiter(scope, inner.value):
                key = self._bp_arg(scope, call)
                if key is not None:
                    marker = dotted_name(inner) or inner.attr
                    ev = Evidence(marker, "router", "explicit", scope.rel, call.lineno)
                    self.bp_limits.setdefault(key, []).append(ev)
        if fin == "Limiter":
            self.limiter_seen = True
            key = _Ref("limiter", scope.rel, target) if target else ("call", id(call))
            self._global_limit(scope, call, key)
        elif fin == "CSRFProtect" and call.args:
            self._protect(scope, call)
        elif fin == "Session" and call.args and self._from_lib(scope, func, "flask_session"):
            self.session_ext = True
        elif fin == "CORS" and self._from_lib(scope, func, "flask_cors"):
            self._cors(scope, call)

    def _method_call(self, scope: _Scope, call: ast.Call, func: ast.Attribute, dev: bool):
        attr = func.attr
        if isinstance(func.value, ast.Attribute) and func.value.attr == "config":
            app = self._owner(self.ref(scope, func.value.value))
            if isinstance(app, _AppKey):
                self._config_call(app, scope, call, attr, dev)
            return
        ref = self.ref(scope, func.value)
        owner = self._owner(ref)
        if owner is not None:
            if attr == "register_blueprint":
                self._mount(scope, owner, call)
            elif attr == "add_url_rule":
                self._url_rule(scope, owner, call)
            elif attr in ("before_request", "before_app_request") and call.args:
                target = self.ref(scope, call.args[0])
                node = self._def(target)
                if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
                    kind = _app_target(owner) if attr == "before_app_request" else owner
                    self._guard(self.def_scope[target], kind, node, call.lineno)
            elif attr == "run" and isinstance(owner, _AppKey):
                self.runs.append((owner, scope.rel, call.lineno, call, scope.env))
            return
        if attr == "register_blueprint":
            key = self._bp_arg(scope, call)
            if key is not None:
                self._loose_mounts.add(key)
            else:
                self._opaque_mounts.add(None)
            return
        if ref is None:
            if attr in LIMIT_DECORATORS | {"exempt"} and self._is_limiter(scope, func.value):
                self._limiter_call(scope, call, attr)
            return
        if ref.kind == "csrf":
            if attr == "init_app" and call.args:
                self._protect(scope, call)
            elif attr == "exempt" and call.args:
                key = self._bp_arg(scope, call)
                if key is not None:
                    self.bp_csrf_exempt.add(key)
                node = self._def(self.ref(scope, call.args[0]))
                if node is not None:
                    self.csrf_exempt_funcs.add(id(node))
        elif ref.kind == "limiter":
            if attr == "init_app":
                self.limiter_seen = True
                self._global_limit(scope, call, ref)
                app_node = call.args[0] if call.args else kwarg(call, "app")
                self._bind_limiter(scope, ref, app_node, required=True)
            else:
                self._limiter_call(scope, call, attr)
        elif ref.kind == "session" and attr == "init_app" and call.args:
            self.session_ext = True

    def _limiter_call(self, scope: _Scope, call: ast.Call, attr: str) -> None:
        if attr == "exempt" and call.args:
            key = self._bp_arg(scope, call)
            if key is not None:
                self.bp_limit_exempt.add(key)

    def _bp_arg(self, scope: _Scope, call: ast.Call) -> tuple[str, str] | None:
        if not call.args:
            return None
        owner = self._owner(self.ref(scope, call.args[0]))
        return owner if isinstance(owner, tuple) else None

    def _def(
        self, ref: _Ref | None
    ) -> ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef | None:
        if ref is None or ref.kind not in ("func", "class") or ref not in self.def_scope:
            return None
        return self.def_scope[ref].defs.get(ref.name)

    def _global_limit(self, scope: _Scope, call: ast.Call, key: object) -> None:
        src = self.limiters.setdefault(key, _LimitSrc())
        for name in GLOBAL_LIMIT_KWARGS:
            node = kwarg(call, name)
            if node is None:
                continue
            value = const_value(node, scope.env)
            if value is NOT_CONST or value:
                ev = Evidence(f"Limiter({name})", "app", "explicit", scope.rel, call.lineno)
                src.evidence.append(ev)
        if final_name(call.func) == "Limiter":
            # ``Limiter(app=app)`` / ``Limiter(app)``; a first positional argument that is not
            # an app is the key function (``Limiter(get_remote_address, …)``).
            app_kw = kwarg(call, "app")
            if app_kw is not None:
                self._bind_limiter(scope, key, app_kw, required=True)
            elif call.args and not isinstance(call.args[0], ast.Starred):
                self._bind_limiter(scope, key, call.args[0], required=False)

    def _bind_limiter(
        self, scope: _Scope, key: object, node: ast.expr | None, *, required: bool
    ) -> None:
        src = self.limiters.setdefault(key, _LimitSrc())
        app = self._owner(self.ref(scope, node)) if node is not None else None
        if isinstance(app, _AppKey):
            src.apps.add(app)
        elif required:
            src.unscoped = True

    def _protect(self, scope: _Scope, call: ast.Call) -> None:
        app = self._owner(self.ref(scope, call.args[0]))
        if isinstance(app, _AppKey) and app not in self.csrf_protect:
            ev = Evidence("CSRFProtect", "app", "explicit", scope.rel, call.lineno)
            self.csrf_protect[app] = ev

    def _cors(self, scope: _Scope, call: ast.Call) -> None:
        if kwarg(call, "resources") is not None:
            return
        credentials = const_value(kwarg(call, "supports_credentials"), scope.env) is True
        origins_node = kwarg(call, "origins")
        if origins_node is None:
            mode = "reflect" if credentials else "star"
        else:
            origins = const_value(origins_node, scope.env)
            star = origins == "*" or (isinstance(origins, list) and "*" in origins)
            if not star:
                return
            mode = "star"
        self._site("cors", scope.rel, call.lineno, {"mode": mode, "credentials": credentials})

    def _mount(self, scope: _Scope, owner: object, call: ast.Call) -> None:
        node = call.args[0] if call.args else kwarg(call, "blueprint")
        child_ref = self.ref(scope, node) if node is not None else None
        child = self._owner(child_ref)
        if not isinstance(child, tuple) or child_ref is None:
            if node is not None:
                self._opaque_mounts.add(owner)
            return
        own = self.bps[child].prefix
        prefix_node = kwarg(call, "url_prefix")
        prefix = own if prefix_node is None else self._prefix_of(prefix_node, scope.env, absent=own)
        via_import = child_ref.rel != scope.rel or (
            isinstance(owner, tuple) and owner[0] != scope.rel
        )
        self.mounts.setdefault(child, []).append(_Mount(owner, prefix, via_import))

    def _url_rule(self, scope: _Scope, owner: object, call: ast.Call) -> None:
        rule = _const_str(_arg(call, 0, "rule"), scope.env)
        endpoint = _const_str(_arg(call, 1, "endpoint"), scope.env)
        view = _arg(call, 2, "view_func")
        methods = _methods_of(kwarg(call, "methods"), scope.env)
        explicit_methods = kwarg(call, "methods") is not None
        handler: str | None = None
        funcs: list[ast.FunctionDef | ast.AsyncFunctionDef] = []
        decorators: list[ast.expr] = []
        hscope: _Scope | None = None
        handler_line: int | None = None
        node_ids: tuple[int, ...] = ()
        default_methods = ["GET"]
        if isinstance(view, ast.Call) and isinstance(view.func, ast.Attribute):
            if view.func.attr == "as_view":
                ref = self.ref(scope, view.func.value)
                node = self._def(ref)
                endpoint = endpoint or _const_str(_arg(view, 0, "name"), scope.env)
                handler = dotted_name(view.func.value)
                if isinstance(node, ast.ClassDef) and ref is not None:
                    hscope = self.def_scope[ref]
                    handler = node.name
                    handler_line = node.lineno if hscope.rel == scope.rel else None
                    funcs, decorators, verbs = _view_class(node)
                    default_methods = verbs or ["*"]
                    node_ids = (id(node),)
        elif view is not None:
            ref = self.ref(scope, view)
            node = self._def(ref)
            handler = dotted_name(view)
            if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef) and ref is not None:
                hscope = self.def_scope[ref]
                handler = node.name
                handler_line = node.lineno if hscope.rel == scope.rel else None
                funcs, decorators = [node], list(node.decorator_list)
                node_ids = (id(node),)
        if methods is None:
            methods = ["*"] if explicit_methods else default_methods
        self.regs.append(
            _Reg(
                owner=owner,
                kind="route",
                rel=scope.rel,
                line=call.lineno,
                rule=rule,
                methods=methods,
                handler=handler,
                endpoint=endpoint or handler,
                handler_line=handler_line,
                funcs=funcs,
                decorators=decorators,
                scope=hscope,
                node_ids=node_ids,
            )
        )

    def _config_call(
        self, app: _AppKey, scope: _Scope, call: ast.Call, attr: str, dev: bool
    ) -> None:
        if attr in ("update", "from_mapping"):
            for arg in call.args:
                if isinstance(arg, ast.Dict):
                    for key_node, value in zip(arg.keys, arg.values, strict=True):
                        key = _const_str(key_node, scope.env)
                        if key is not None:
                            self._cfg(app, scope, key, value, value.lineno, dev)
            for keyword in call.keywords:
                if keyword.arg is not None:
                    self._cfg(app, scope, keyword.arg, keyword.value, keyword.value.lineno, dev)
        elif attr == "from_object" and call.args:
            self._from_object(app, scope, call.args[0])
        elif attr == "from_pyfile" and call.args:
            name = _const_str(call.args[0], scope.env)
            if name is not None:
                here = _dir(scope.rel)
                rel = name if here == "." else f"{here}/{name}"
                if rel in self.scopes:
                    self._settings_module(app, self.scopes[rel])

    def _from_object(self, app: _AppKey, scope: _Scope, node: ast.expr) -> None:
        name = _const_str(node, scope.env)
        if name is not None:
            known = self.known
            root = self.root.root
            rel = resolve_module(name, scope.rel, level=0, app_root=root, known=known)
            if rel is not None and rel in self.scopes:
                self._settings_module(app, self.scopes[rel])
                return
            head, _, tail = name.rpartition(".")
            rel = resolve_module(head, scope.rel, level=0, app_root=root, known=known)
            if rel is not None and rel in self.scopes and head:
                self._settings_class(app, self.scopes[rel], tail, INCLUDE_DEPTH)
            return
        ref = self.ref(scope, node)
        if ref is None:
            return
        if ref.kind == "module" and ref.rel in self.scopes:
            self._settings_module(app, self.scopes[ref.rel])
        elif ref.kind == "class" and ref in self.def_scope:
            self._settings_class(app, self.def_scope[ref], ref.name, INCLUDE_DEPTH)

    def _settings_module(self, app: _AppKey, scope: _Scope) -> None:
        self._load(app, scope, (scope.rel, None), SETTINGS_MODULE_DEPTH)

    def _settings_class(self, app: _AppKey, scope: _Scope, name: str, depth: int) -> None:
        self._load(app, scope, (scope.rel, name), depth)

    def _load(self, app: _AppKey, scope: _Scope, unit: _Unit, depth: int) -> None:
        """Record one ``from_object`` / ``from_pyfile`` load into ``app``'s config. Each
        unit's own keys are read once (``_unit``, shared by every app); a repeat load is one
        log entry, not another copy of its keys."""
        self._cfg_log.setdefault(app, []).append((scope, unit, depth))
        self._config_maps.pop(app, None)

    def _unit(self, scope: _Scope, unit: _Unit) -> tuple[list[_Cfg], list[str]] | None:
        """(own UPPER assignments, base class names) of a settings unit, read once. ``None``
        for a class name that is not a class defined in ``scope``."""
        if unit in self._units:
            return self._units[unit]
        name = unit[1]
        entries: list[_Cfg] = []
        bases: list[str] = []
        if name is None:
            stmts: Iterable[tuple[ast.stmt, bool]] = _walk(scope.body)
        else:
            node = scope.defs.get(name)
            if not isinstance(node, ast.ClassDef):
                self._units[unit] = None
                return None
            bases = [b.id for b in node.bases if isinstance(b, ast.Name) and b.id != name]
            stmts = ((stmt, False) for stmt in node.body)
        for stmt, dev in stmts:
            if isinstance(stmt, ast.Assign):
                for target in stmt.targets:
                    if isinstance(target, ast.Name) and target.id.isupper():
                        entries.append(self._entry(scope, target.id, stmt.value, stmt.lineno, dev))
        self._units[unit] = (entries, bases)
        return self._units[unit]

    def _config(self, app: _AppKey | None) -> dict[str, _Cfg]:
        """Final config entry per key of one app (``{}`` for None): the last write wins, a
        loaded class's bases are written before its own body (to ``INCLUDE_DEPTH``). The log is
        folded backwards, so a key that is already set is never overwritten, and a unit already
        applied later at the same or a greater depth is skipped with its bases: each unit is
        read at most once per depth and app, however often it is loaded or shared (repeated
        bases, diamonds, cycles)."""
        if app is None:
            return {}
        if app in self._config_maps:
            return self._config_maps[app]
        final: dict[str, _Cfg] = {}
        applied: dict[_Unit, int] = {}

        def put(entries: list[_Cfg]) -> None:
            for cfg in reversed(entries):
                final.setdefault(cfg.key, cfg)

        for item in reversed(self._cfg_log.get(app, [])):
            if isinstance(item, _Cfg):
                final.setdefault(item.key, item)
                continue
            stack = [item]
            while stack:
                scope, unit, depth = stack.pop()
                if depth <= 0 or applied.get(unit, 0) >= depth:
                    continue
                read = self._unit(scope, unit)
                if read is None:
                    continue
                applied[unit] = depth
                entries, bases = read
                put(entries)
                # Bases were written before the body, the last base last: the stack pops the
                # last base first, so the fold meets them in reverse write order.
                stack.extend((scope, (unit[0], base), depth - 1) for base in bases)
        self._config_maps[app] = final
        return final

    def _guard(
        self,
        scope: _Scope,
        owner: object,
        func: ast.FunctionDef | ast.AsyncFunctionDef,
        line: int,
    ) -> None:
        facts = self._facts([func], scope)
        if not (facts.explicit or facts.heuristic or _denies(func.body)):
            return
        exempt, unknown = _guard_scope(func, scope.env)
        strength = "explicit" if facts.explicit else "heuristic"
        scope_name = "router" if isinstance(owner, tuple) else "app"
        ev = Evidence(f"before_request:{func.name}", scope_name, strength, scope.rel, line)
        guard = _Guard(ev, exempt, unknown)
        if isinstance(owner, _AppKey):
            self.app_guards.setdefault(owner, []).append(guard)
        elif isinstance(owner, _AppsOf):
            self.bp_app_guards.setdefault(owner.bp, []).append(guard)
        elif isinstance(owner, tuple):
            self.bp_guards.setdefault(owner, []).append(guard)

    def _sweep(self, scope: _Scope) -> None:
        """``set_cookie`` calls anywhere in a module that imports Flask / Quart / Werkzeug."""
        libs = {
            b.module.split(".", 1)[0]
            for b in scope.names.values()
            if isinstance(b, Imported) and b.level == 0
        }
        if not libs & FLASK_LIBS:
            return
        for node in ast.walk(ast.Module(body=scope.body, type_ignores=[])):
            if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute):
                continue
            if node.func.attr != "set_cookie":
                continue
            name = _const_str(_arg(node, 0, "key"), scope.env)
            if name is None:
                continue
            missing = [
                label
                for label, index, kw in (("HttpOnly", 7, "httponly"), ("Secure", 6, "secure"))
                if _flag_off(_arg(node, index, kw), scope.env)
            ]
            if missing:
                self._site("set_cookie", scope.rel, node.lineno, {"name": name, "missing": missing})

    # -- handler facts

    def _facts(
        self, funcs: list[ast.FunctionDef | ast.AsyncFunctionDef], scope: _Scope | None
    ) -> _Facts:
        """Handler facts of ``funcs`` (memoized: a helper many handlers call is read once)."""
        key = (id(scope), *(id(f) for f in funcs))
        if key not in self._facts_memo:
            self._facts_memo[key] = self._read_facts(funcs, scope)
        return self._facts_memo[key]

    def _read_facts(
        self, funcs: list[ast.FunctionDef | ast.AsyncFunctionDef], scope: _Scope | None
    ) -> _Facts:
        facts = _Facts()
        rel = scope.rel if scope is not None else self.root.entry_file
        body = [stmt for f in funcs for stmt in f.body]
        derived = _request_names(body)
        clients = _client_names(body)
        for node in _nodes(body):
            if isinstance(node, ast.Attribute):
                dotted = dotted_name(node)
                if dotted in BODY_ATTRS:
                    facts.body.add(BODY_ATTRS[dotted])
                elif dotted == "request.cookies":
                    facts.session_read = True
                elif dotted == "request.authorization":
                    facts.auth_header = True
            elif isinstance(node, ast.Name):
                if node.id == "session" and isinstance(node.ctx, ast.Load):
                    facts.session_read = True
                elif node.id == "svix":
                    facts.signature = True
            elif isinstance(node, ast.Constant) and isinstance(node.value, str):
                if any(h in node.value.lower() for h in SIGNATURE_HEADERS):
                    facts.signature = True
            elif isinstance(node, ast.Call):
                self._call_facts(node, facts, rel, derived, clients)
            elif isinstance(node, ast.Subscript):
                key = _const_str(node.slice, {})
                if key is None:
                    continue
                if key.lower() in PASSWORD_FIELDS and _from_request(node.value, derived):
                    facts.password = True
                if key.lower() == "authorization" and dotted_name(node.value) == "request.headers":
                    facts.auth_header = True
                    facts.heuristic.append(
                        Evidence("Authorization header", "route", "heuristic", rel, node.lineno)
                    )
            elif isinstance(node, ast.Assign | ast.AugAssign | ast.AnnAssign):
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                for target in targets:
                    if isinstance(target, ast.Subscript) and _is_session(target.value):
                        facts.session_writes.append(node.lineno)
            elif isinstance(node, ast.If):
                tags = _test_tags(node.test)
                if not tags or not _denies([*node.body, *node.orelse]):
                    continue
                if "explicit" in tags:
                    marker, strength, bucket = "current_user.is_authenticated", "explicit", "e"
                else:
                    marker, strength, bucket = "session_check", "heuristic", "h"
                ev = Evidence(marker, "route", strength, rel, node.lineno)
                (facts.explicit if bucket == "e" else facts.heuristic).append(ev)
        return facts

    def _call_facts(
        self, call: ast.Call, facts: _Facts, rel: str, derived: set[str], clients: set[str]
    ) -> None:
        dotted = dotted_name(call.func) or ""
        fin = final_name(call.func) or ""
        if dotted and is_login_call(dotted):
            facts.login_call = True
        if fin in WRITE_CALLS:
            facts.write = True
        if _is_signature_call(call, dotted, fin):
            facts.signature = True
        if isinstance(call.func, ast.Attribute) and _is_session(call.func.value):
            if fin == "clear":
                facts.session_clears.append(call.lineno)
            elif fin in ("update", "setdefault"):
                facts.session_writes.append(call.lineno)
        if fin == "get" and call.args and isinstance(call.func, ast.Attribute):
            key = _const_str(call.args[0], {})
            if key is not None:
                holder = call.func.value
                if key.lower() in PASSWORD_FIELDS and _from_request(holder, derived):
                    facts.password = True
                if key.lower() == "authorization" and dotted_name(holder) == "request.headers":
                    facts.auth_header = True
                    facts.heuristic.append(
                        Evidence("Authorization header", "route", "heuristic", rel, call.lineno)
                    )
                    return
        if _on_client(call.func, clients):
            return
        if fin in EXPLICIT_CALLS:
            facts.explicit.append(Evidence(fin, "route", "explicit", rel, call.lineno))
        elif dotted == "jwt.decode" or dotted.endswith(".jwt.decode"):
            facts.heuristic.append(Evidence(dotted, "route", "heuristic", rel, call.lineno))
        elif fin and auth_word(fin) and not is_login_call(dotted or fin):
            facts.heuristic.append(Evidence(dotted or fin, "route", "heuristic", rel, call.lineno))

    def _callee_facts(self, reg: _Reg) -> tuple[bool, bool, bool]:
        """(reads a password, calls a login function, checks a webhook signature) in the
        same-file functions the handler calls."""
        if reg.scope is None:
            return False, False, False
        names = {f.name for f in reg.funcs}
        password = login = signature = False
        seen: set[str] = set()
        for node in _nodes([s for f in reg.funcs for s in f.body]):
            if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Name):
                continue
            name = node.func.id
            if name in names or name in seen:
                continue
            seen.add(name)
            callee = reg.scope.defs.get(name)
            if callee is None and reg.scope.parent is not None:
                callee = reg.scope.parent.defs.get(name)
            if isinstance(callee, ast.FunctionDef | ast.AsyncFunctionDef):
                facts = self._facts([callee], reg.scope)
                password = password or facts.password
                login = login or facts.login_call
                signature = signature or facts.signature
        return password, login, signature

    def _decorator_evidence(self, reg: _Reg) -> tuple[list[Evidence], list[Evidence], bool]:
        """(auth evidence, limit evidence, limit exempt) from the handler's decorators."""
        auth: list[Evidence] = []
        limits: list[Evidence] = []
        exempt = False
        scope = reg.scope
        if scope is None:
            return auth, limits, exempt
        for dec in reg.decorators:
            target = dec.func if isinstance(dec, ast.Call) else dec
            dotted = dotted_name(target) or final_name(target) or ""
            fin = final_name(target) or ""
            if isinstance(target, ast.Attribute) and self._is_limiter(scope, target.value):
                if fin in LIMIT_DECORATORS and isinstance(dec, ast.Call):
                    limits.append(Evidence(dotted, "route", "explicit", scope.rel, dec.lineno))
                    continue
                if fin == "exempt":
                    exempt = True
                    continue
            if fin in EXPLICIT_DECORATORS:
                auth.append(Evidence(dotted, "route", "explicit", scope.rel, dec.lineno))
            elif fin and auth_word(fin):
                auth.append(Evidence(dotted, "route", "heuristic", scope.rel, dec.lineno))
        return auth, limits, exempt

    # -- routes

    def _chains(self, key: tuple[str, str], depth: int) -> list[_Chain]:
        """Mount chains from the app down to blueprint ``key``: at most ``MAX_CHAINS``, at most
        ``depth`` nested mounts. Memoized per (blueprint, depth); depth falls on every step, so
        a dense or cyclic mount graph costs blueprints × depth × mounts."""
        memo_key = (key, depth)
        if memo_key in self._chain_memo:
            return self._chain_memo[memo_key]
        chains: list[_Chain] = []
        bp = self.bps[key]
        cut = key in self._loose_mounts
        for mount in self.mounts.get(key, []):
            if isinstance(mount.parent, _AppKey):
                chains.append(
                    _Chain((mount.prefix,), (bp.name,), (key,), mount.via_import, mount.parent)
                )
            elif isinstance(mount.parent, tuple) and depth <= 0:
                cut = True
            elif isinstance(mount.parent, tuple):
                parents = self._chains(mount.parent, depth - 1)
                cut = cut or (mount.parent, depth - 1) in self._chain_cut
                for p in parents:
                    chains.append(
                        _Chain(
                            p.prefixes + (mount.prefix,),
                            p.names + (bp.name,),
                            p.bps + (key,),
                            p.via_import or mount.via_import,
                            p.app,
                        )
                    )
            if len(chains) >= MAX_CHAINS:
                cut = True
                break
        if cut:
            self._chain_cut.add(memo_key)
        self._chain_memo[memo_key] = chains[:MAX_CHAINS]
        return self._chain_memo[memo_key]

    def _plan(self, owner: object) -> list[tuple[_Chain, str]]:
        """(chain, path status) per way the owner reaches the app."""
        if isinstance(owner, _AppKey):
            return [(_Chain((), (), (), False, owner), "resolved")]
        chains = self._chains(owner, INCLUDE_DEPTH)
        if chains:
            return [(chain, "resolved") for chain in chains]
        bp = self.bps[owner]
        return [(_Chain((bp.prefix,), (bp.name,), (owner,), False), "unmounted")]

    def _bp_apps(self, key: tuple[str, str]) -> tuple[frozenset[_AppKey], bool]:
        """(apps that register blueprint ``key``, whether that set is complete): it is not
        when the blueprint has no mount chain to an app, a mount lies past ``INCLUDE_DEPTH``,
        it or an ancestor is registered on a receiver that cannot be resolved, or its chains
        hit ``MAX_CHAINS``."""
        chains = self._chains(key, INCLUDE_DEPTH)
        apps = frozenset(c.app for c in chains if c.app is not None)
        return apps, bool(apps) and (key, INCLUDE_DEPTH) not in self._chain_cut

    def _config_limits(self, app: _AppKey | None) -> list[Evidence]:
        if not self.limiter_seen:
            return []
        final = self._config(app)
        out: list[Evidence] = []
        for cfg_key in GLOBAL_LIMIT_CONFIG:
            cfg = final.get(cfg_key)
            if cfg is not None and (cfg.value is NOT_CONST or cfg.value):
                out.append(Evidence(cfg_key, "config", "explicit", cfg.rel, cfg.line))
        return out

    def _level(self, app: _AppKey | None) -> _Level:
        """App-level state for the routes of ``app`` (memoized). None is an unmounted
        blueprint's routes: the root's only app when it has one; with several apps it is every
        app combined, and any guard of any of them makes the route ``unknown``, since it cannot
        be scoped. A blueprint's ``before_app_request`` applies to the apps that register it,
        and makes the other apps' routes ``unknown`` when that set cannot be read."""
        if app is None and len(self.apps) == 1:
            app = next(iter(self.apps))
        if app in self._levels:
            return self._levels[app]
        if app is None and self.apps:
            level = self._combined([self._level(a) for a in sorted(self.apps)])
        else:
            guards = list(self.app_guards.get(app, [])) if app is not None else []
            unknown = False
            for bp, bp_guards in self.bp_app_guards.items():
                apps, complete = self._bp_apps(bp)
                if len(self.apps) <= 1 or app in apps:
                    guards.extend(bp_guards)
                elif not complete or self._opaque(app):
                    unknown = True
            limits = [
                ev
                for src in self.limiters.values()
                if src.unscoped or not src.apps or app in src.apps
                for ev in src.evidence
            ]
            final = self._config(app)
            off = final.get("WTF_CSRF_ENABLED")
            csrf_off = (
                Evidence("WTF_CSRF_ENABLED", "config", "explicit", off.rel, off.line)
                if off is not None and _falsy(off.value)
                else None
            )
            level = _Level(
                guards=guards,
                unknown=unknown,
                limits=limits + self._config_limits(app),
                body_limit=_body_limit(final.get("MAX_CONTENT_LENGTH")),
                csrf_off=csrf_off,
                csrf_protect=self.csrf_protect.get(app) if app is not None else None,
            )
        self._levels[app] = level
        return level

    def _opaque(self, app: _AppKey | None) -> bool:
        """``app`` registers a blueprint the adapter cannot resolve, directly or through a
        blueprint mounted on it (or on a receiver it cannot resolve)."""
        if None in self._opaque_mounts or app in self._opaque_mounts:
            return True
        for owner in self._opaque_mounts:
            if isinstance(owner, tuple):
                apps, complete = self._bp_apps(owner)
                if not complete or app in apps:
                    return True
        return False

    @staticmethod
    def _combined(levels: list[_Level]) -> _Level:
        limits = [ev for level in levels for ev in level.limits]
        body = {level.body_limit for level in levels}
        csrf = {(level.csrf_off, level.csrf_protect) for level in levels}
        off, protect = next(iter(csrf)) if len(csrf) == 1 else (None, None)
        return _Level(
            guards=[],
            unknown=any(level.guards or level.unknown for level in levels),
            limits=cap_evidence(limits),
            body_limit=next(iter(body)) if len(body) == 1 else None,
            csrf_off=off,
            csrf_protect=protect,
            csrf_mixed=len(csrf) > 1,
        )

    def _routes(self) -> list[Route]:
        routes: list[Route] = []
        for reg in self.regs:
            plan = self._plan(reg.owner)
            facts = self._facts(reg.funcs, reg.scope) if reg.funcs else _Facts()
            callee = self._callee_facts(reg)
            for chain, status in plan:
                routes.append(self._route(reg, chain, status, facts, callee))
        routes.sort(key=lambda r: (r.file, r.line, r.path, r.methods))
        return routes

    def _route(
        self,
        reg: _Reg,
        chain: _Chain,
        status: str,
        facts: _Facts,
        callee: tuple[bool, bool, bool],
    ) -> Route:
        callee_password, callee_login, callee_signature = callee
        parts = [*chain.prefixes, reg.rule]
        if None in parts:
            last = max(i for i, p in enumerate(parts) if p is None)
            raw = join_paths(UNKNOWN_PREFIX, *(p for p in parts[last + 1 :] if p))
            if status == "resolved":
                status = "prefix_unknown"
        else:
            raw = join_paths(*(p for p in parts if p))
        path = flask_path(raw)
        endpoint = reg.endpoint
        if not isinstance(reg.owner, _AppKey):
            if endpoint is None or None in chain.names:
                endpoint = None
            else:
                endpoint = ".".join(str(n) for n in (*chain.names, endpoint))
        dec_auth, dec_limits, dec_exempt = self._decorator_evidence(reg)
        level = self._level(chain.app)
        app_ev, app_unknown = _applicable(level.guards, endpoint, reg.handler)
        router_ev: list[Evidence] = []
        unknown = app_unknown or level.unknown
        router_limits: list[Evidence] = []
        exempt = dec_exempt
        # csrf.exempt(view) may be written after the def, so it is read here, not when the
        # decorator is.
        csrf_exempt = any(i in self.csrf_exempt_funcs for i in reg.node_ids)
        for key in chain.bps:
            ev, unk = _applicable(self.bp_guards.get(key, []), endpoint, reg.handler)
            router_ev.extend(ev)
            unknown = unknown or unk
            router_limits.extend(self.bp_limits.get(key, []))
            exempt = exempt or key in self.bp_limit_exempt
            csrf_exempt = csrf_exempt or key in self.bp_csrf_exempt
        auth = resolve_auth(
            [*dec_auth, *facts.explicit, *facts.heuristic],
            router_ev,
            app_ev,
            unknown=unknown,
            edge=self.edge.auth,
        )
        rate_limit = resolve_limit(
            dec_limits, router_limits, level.limits, exempt=exempt, edge=self.edge.limit
        )
        markers: set[str] = set()
        password = facts.password or callee_password
        if password:
            markers.add("reads_password")
        if (
            facts.signature
            or callee_signature
            or any(
                _is_signature_name(final_name(d.func if isinstance(d, ast.Call) else d) or "")
                for d in reg.decorators
            )
        ):
            markers.add("webhook_signature")
        if self.limiter_seen and not (level.limits or dec_limits or router_limits or exempt):
            markers.add("limiter_unapplied")
        if self.session_ext and facts.session_writes:
            markers.add("session_write")
            first_write = min(facts.session_writes)
            if any(line < first_write for line in facts.session_clears):
                markers.add("session_rotated")
        hrel = reg.scope.rel if reg.scope is not None else reg.rel
        return make_route(
            self.app,
            kind=reg.kind,
            methods=reg.methods,
            path=path,
            path_status=status,
            handler=reg.handler,
            file=reg.rel,
            line=reg.line,
            handler_line=reg.handler_line,
            auth=auth,
            rate_limit=rate_limit,
            csrf=self._csrf(reg, facts, csrf_exempt, hrel, level),
            body=[k for k in BODY_KINDS if k in facts.body],
            body_limit=level.body_limit,
            write_marker=facts.write,
            login_handler=password or facts.login_call or callee_login,
            markers=markers,
            via_import=chain.via_import,
        )

    @staticmethod
    def _csrf(reg: _Reg, facts: _Facts, exempt: bool, hrel: str, level: _Level) -> State:
        if level.csrf_mixed:
            return State("unknown")  # an unmounted blueprint of apps that disagree
        if level.csrf_off is not None:
            return State("off", [level.csrf_off])
        if exempt:
            return State(
                "exempt", [Evidence("csrf.exempt", "route", "explicit", reg.rel, reg.line)]
            )
        if level.csrf_protect is not None:
            return State("protected", [level.csrf_protect])
        if facts.auth_header and not facts.session_read:
            ev = Evidence("bearer_only", "route", "heuristic", hrel, reg.handler_line or reg.line)
            return State("not_needed", [ev])
        return State("unknown")

    def _csrf_global(self) -> str:
        """The root's CSRF state when every app agrees, else ``unknown``."""
        levels = [self._level(a) for a in sorted(self.apps)] or [self._level(None)]
        states = {
            "off" if lv.csrf_off else "protected" if lv.csrf_protect else "unknown" for lv in levels
        }
        return states.pop() if len(states) == 1 else "unknown"

    # -- config and sites

    def _site(self, kind: str, rel: str, line: int, data: dict) -> None:
        self.sites.append(Site(kind, rel, line, self.app.id, self.app.framework, data))

    def _config_sites(self) -> None:
        """Settings sites of every app's own final config; a settings module two apps load
        gives one site."""
        seen: set[tuple[str, str, int, str]] = set()
        for app in sorted(self._cfg_log):
            for kind, rel, line, data in self._app_config_sites(app):
                key = (kind, rel, line, repr(data))
                if key not in seen:
                    seen.add(key)
                    self._site(kind, rel, line, data)
        for app, rel, line in self.debug_attrs:
            data = {"value": True, "binds_all": self._app_binds_all(app), "source": "attr"}
            self._site("debug", rel, line, data)

    def _app_binds_all(self, app: _AppKey) -> bool:
        return any(self._binds_all(call, env) for a, _, _, call, env in self.runs if a == app)

    def _app_config_sites(self, app: _AppKey) -> list[tuple[str, str, int, dict]]:
        out: list[tuple[str, str, int, dict]] = []
        final = self._config(app)
        offending: list[tuple[_Cfg, dict]] = []
        secure = final.get("SESSION_COOKIE_SECURE")
        for key in ("SESSION_COOKIE_SECURE", "SESSION_COOKIE_HTTPONLY"):
            cfg = final.get(key)
            if cfg is not None and _falsy(cfg.value):
                offending.append((cfg, {"value": cfg.value, "expected": True}))
        samesite = final.get("SESSION_COOKIE_SAMESITE")
        if samesite is not None and (
            samesite.value is None
            or (isinstance(samesite.value, str) and samesite.value.lower() == "none")
        ):
            if secure is None or secure.value is not True:
                offending.append((samesite, {"value": samesite.value, "expected": "Lax"}))
        by_file: dict[str, list[tuple[_Cfg, dict]]] = {}
        for cfg, extra in offending:
            by_file.setdefault(cfg.rel, []).append((cfg, extra))
        for rel, items in sorted(by_file.items()):
            items.sort(key=lambda item: item[0].line)
            settings = [
                {
                    "setting": cfg.key,
                    "value": extra["value"],
                    "expected": extra["expected"],
                    "line": cfg.line,
                    "explicit": True,
                }
                for cfg, extra in items
            ]
            dev = all(cfg.dev for cfg, _ in items)
            data = {"lib": "flask", "settings": settings, "dev": dev}
            out.append(("cookie_config", rel, items[0][0].line, data))
        lifetime = final.get("PERMANENT_SESSION_LIFETIME")
        if lifetime is not None:
            seconds = _seconds(lifetime.node, self._env(lifetime.rel))
            if seconds is not None:
                data = {"setting": "PERMANENT_SESSION_LIFETIME", "seconds": seconds}
                out.append(("session_lifetime", lifetime.rel, lifetime.line, data))
        debug = final.get("DEBUG")
        if debug is not None and debug.value is True:
            data = {"value": True, "binds_all": self._app_binds_all(app), "source": "config"}
            out.append(("debug", debug.rel, debug.line, data))
        return out

    def _env(self, rel: str) -> dict:
        scope = self.scopes.get(rel)
        return scope.env if scope is not None else {}

    @staticmethod
    def _host(call: ast.Call, env: dict) -> str | None:
        host = _const_str(_arg(call, 0, "host"), env)
        return host if host in ALL_INTERFACES else None

    def _binds_all(self, call: ast.Call, env: dict) -> bool:
        return self._host(call, env) is not None

    def _run_sites(self) -> None:
        for _app, rel, line, call, env in self.runs:
            host = self._host(call, env)
            if host is not None:
                self._site("bind_all", rel, line, {"host": host, "call": "app.run"})
            debug = kwarg(call, "debug")
            if debug is not None and const_value(debug, env) is True:
                data = {"value": True, "binds_all": host is not None, "source": "run"}
                self._site("debug", rel, line, data)


# --- module-level helpers that need no adapter state --------------------------------------


def _app_target(owner: object) -> object:
    """Where a ``before_app_request`` on ``owner`` applies: the apps that register a
    blueprint, or the app itself."""
    return _AppsOf(owner) if isinstance(owner, tuple) else owner


def _body_limit(cfg: _Cfg | None) -> str | None:
    value = NOT_CONST if cfg is None else cfg.value
    return str(value) if isinstance(value, int | float) and not isinstance(value, bool) else None


def _is_app_assign(node: ast.AST) -> bool:
    return (
        isinstance(node, ast.Assign | ast.AnnAssign)
        and isinstance(node.value, ast.Call)
        and final_name(node.value.func) in APP_CTORS
    )


def _view_class(
    node: ast.ClassDef,
) -> tuple[list[ast.FunctionDef | ast.AsyncFunctionDef], list[ast.expr], list[str]]:
    """(handler methods, ``decorators = [...]`` items plus class decorators, HTTP verbs)."""
    defs = {s.name: s for s in node.body if isinstance(s, ast.FunctionDef | ast.AsyncFunctionDef)}
    verbs = [m.upper() for m in VIEW_METHODS if m in defs]
    funcs = [defs[m] for m in VIEW_METHODS if m in defs]
    if not funcs and "dispatch_request" in defs:
        funcs = [defs["dispatch_request"]]
    decorators: list[ast.expr] = list(node.decorator_list)
    for stmt in node.body:
        if isinstance(stmt, ast.Assign) and isinstance(stmt.value, ast.List | ast.Tuple):
            if any(isinstance(t, ast.Name) and t.id == "decorators" for t in stmt.targets):
                decorators.extend(stmt.value.elts)
    return funcs, decorators, [m for m in METHODS if m in verbs]


def _guard_scope(func: ast.FunctionDef | ast.AsyncFunctionDef, env: dict) -> tuple[frozenset, bool]:
    """(endpoint names a literal ``request.endpoint in (...)`` test exempts, whether the guard
    reads the route in any other way)."""
    names: set[str] = set()
    consumed: set[int] = set()
    unknown = False
    for node in _nodes(func.body):
        if not isinstance(node, ast.Compare) or len(node.ops) != 1:
            continue
        if dotted_name(node.left) != "request.endpoint" or isinstance(node.left, ast.Call):
            continue
        if not isinstance(node.ops[0], ast.In | ast.NotIn):
            continue
        value = const_value(node.comparators[0], env)
        if isinstance(value, list) and all(isinstance(v, str) for v in value):
            names.update(value)
            consumed.add(id(node.left))
    for node in _nodes(func.body):
        if isinstance(node, ast.Attribute) and id(node) not in consumed:
            if dotted_name(node) in GUARD_ROUTE_READS:
                unknown = True
                break
    return frozenset(names), unknown


def _applicable(
    guards: list[_Guard], endpoint: str | None, handler: str | None
) -> tuple[list[Evidence], bool]:
    """Evidence of the guards that cover a route, and whether one of them cannot be read."""
    evidence: list[Evidence] = []
    unknown = False
    for guard in guards:
        if guard.unknown:
            unknown = True
            continue
        if guard.exempt:
            if endpoint is None:
                tail = handler or ""
                if any(n == tail or n.endswith("." + tail) for n in guard.exempt):
                    unknown = True
                    continue
            elif endpoint in guard.exempt:
                continue
        evidence.append(guard.evidence)
    return evidence, unknown


def _is_signature_name(name: str) -> bool:
    low = name.lower()
    return name in SIGNATURE_CALLS or ("verify" in low and "signature" in low)


def _is_signature_call(call: ast.Call, dotted: str, fin: str) -> bool:
    """A webhook signature check (spec §6.3): ``construct_event(``, ``hmac.compare_digest(``,
    ``Webhook(…).verify(``, ``jwt.decode(``, a ``verify…signature`` callee, …"""
    if _is_signature_name(fin) or dotted == "jwt.decode" or dotted.endswith(".jwt.decode"):
        return True
    func = call.func
    return (
        fin == "verify"
        and isinstance(func, ast.Attribute)
        and isinstance(func.value, ast.Call)
        and final_name(func.value.func) == "Webhook"
    )


def _is_session(node: ast.AST) -> bool:
    return isinstance(node, ast.Name) and node.id == "session"


def _request_names(body: list[ast.stmt]) -> set[str]:
    """Local names assigned from a ``request`` read (``data = request.get_json()``)."""
    names: set[str] = set()
    for node in _nodes(body):
        if isinstance(node, ast.Assign) and _from_request(node.value, set()):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    names.add(target.id)
    return names


def _client_names(body: list[ast.stmt]) -> set[str]:
    """Local names bound to an ``OUTBOUND_CLIENTS`` instance (``ftp = ftplib.FTP(host)``,
    ``with smtplib.SMTP(host) as smtp``)."""
    names: set[str] = set()
    for node in _nodes(body):
        pairs: list[tuple[ast.expr, ast.expr | None]] = []
        if isinstance(node, ast.Assign):
            pairs = [(node.value, target) for target in node.targets]
        elif isinstance(node, ast.With | ast.AsyncWith):
            pairs = [(item.context_expr, item.optional_vars) for item in node.items]
        for value, target in pairs:
            if _is_client_ctor(value) and isinstance(target, ast.Name):
                names.add(target.id)
    return names


def _is_client_ctor(node: ast.expr) -> bool:
    return isinstance(node, ast.Call) and final_name(node.func) in OUTBOUND_CLIENTS


def _on_client(func: ast.expr, clients: set[str]) -> bool:
    """A method call on an outbound client: a bound name or a constructor call."""
    if not isinstance(func, ast.Attribute):
        return False
    receiver = func.value
    return (isinstance(receiver, ast.Name) and receiver.id in clients) or _is_client_ctor(receiver)


def _from_request(node: ast.AST, derived: set[str]) -> bool:
    node = _unawait(node)
    if isinstance(node, ast.Name):
        return node.id in derived
    dotted = dotted_name(node)
    return dotted is not None and dotted.startswith("request.")


def _flag_off(node: ast.expr | None, env: dict) -> bool:
    """A ``secure=`` / ``httponly=`` argument that is absent or literally false."""
    if node is None:
        return True
    value = const_value(node, env)
    return value is not NOT_CONST and _falsy(value)


def _seconds(node: ast.expr, env: dict) -> int | None:
    """``timedelta(days=…, hours=…, …)`` or a number of seconds, folded."""
    value = const_value(node, env)
    if isinstance(value, int | float) and not isinstance(value, bool):
        return int(value)
    if not isinstance(node, ast.Call) or final_name(node.func) != "timedelta":
        return None
    total = 0.0
    parts = [(TIMEDELTA_POSITIONAL[i], arg) for i, arg in enumerate(node.args[:2])]
    if len(node.args) > 2:
        return None
    parts += [(k.arg, k.value) for k in node.keywords if k.arg is not None]
    for unit, arg in parts:
        if unit not in TIMEDELTA_UNITS:
            return None
        amount = const_value(arg, env)
        if not isinstance(amount, int | float) or isinstance(amount, bool):
            return None
        total += amount * TIMEDELTA_UNITS[unit]
    return int(total)


def adapt(root: AppRoot, corpus: Corpus, edge: Edge) -> AdapterResult:
    """Routes, the app record and the settings sites of one Flask / Quart app root."""
    return _Flask(root, corpus, edge).build()
