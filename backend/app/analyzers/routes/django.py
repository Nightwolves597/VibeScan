"""Django adapter (spec §5.3.3): url trees, function and class views, DRF routers, settings.

Everything is read from ``ast`` trees and ``const_value``; nothing is imported or executed.
The root urlconf is ``ROOT_URLCONF`` of the settings module (the one assigning
``INSTALLED_APPS``), else every ``urls.py`` under the app root that no other one includes.
``urlpatterns`` is followed through ``=``, ``+=``, ``.append`` and ``.extend``, and includes
through ``include("mod")``, ``include(module)``, ``include((patterns, "ns"))``,
``include(router.urls)`` with a cycle guard (the chain of urlconfs being walked) and at most
``INCLUDE_DEPTH`` levels. Prefixes are joined as Django joins them: by concatenating the route
strings.
"""

from __future__ import annotations

import ast
from collections.abc import Iterator
from dataclasses import dataclass, field, replace
from typing import TYPE_CHECKING

from app.analyzers.classify import PASSWORD_FIELDS, WRITE_CALLS, is_login_call
from app.analyzers.configscan import truthy
from app.analyzers.guards import auth_word, limit_word, resolve_auth, resolve_limit
from app.analyzers.limits import IMPORT_HOPS, INCLUDE_DEPTH, MAX_ROUTES
from app.analyzers.model import BODY_KINDS, CLASSES, App, Evidence, Route, Site, State, app_id_for
from app.analyzers.paths import MAX_PATH, UNKNOWN_PREFIX, django_path
from app.analyzers.pyfacts import PyModule, dotted_name, final_name, kwarg, resolve_module
from app.analyzers.routes import AdapterResult, make_route
from app.analyzers.textutil import NOT_CONST, const_value, strip_controls

if TYPE_CHECKING:
    from app.analyzers.corpus import Corpus
    from app.analyzers.detect import AppRoot
    from app.analyzers.guards import Edge

FRAMEWORK = "django"
URL_FUNCS = frozenset({"path", "re_path", "url"})
# Calls whose positional arguments are themselves url pattern lists.
PATTERN_PASSTHROUGH = frozenset({"format_suffix_patterns", "i18n_patterns"})
METHOD_ORDER = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS")
VIEW_METHODS = ("get", "post", "put", "patch", "delete")

AUTH_DECORATORS = frozenset(
    {
        "login_required",
        "permission_required",
        "user_passes_test",
        "staff_member_required",
        "superuser_required",
    }
)
AUTH_MIXINS = frozenset({"LoginRequiredMixin", "PermissionRequiredMixin", "UserPassesTestMixin"})
# Decorator names that match AUTH_WORD but are not an auth check.
NOT_AUTH_DECORATORS = frozenset(
    {
        "login_not_required",
        "csrf_protect",
        "csrf_exempt",
        "requires_csrf_token",
        "ensure_csrf_cookie",
        "permission_classes",
        "authentication_classes",
        "sensitive_post_parameters",
        "sensitive_variables",
    }
)
FUNCTION_METHOD_DECORATORS = {
    "require_POST": ["POST"],
    "require_GET": ["GET"],
    "require_safe": ["GET", "HEAD"],
}
GENERIC_METHODS = {
    "TemplateView": ["GET"],
    "ListView": ["GET"],
    "DetailView": ["GET"],
    "CreateView": ["GET", "POST"],
    "FormView": ["GET", "POST"],
    "UpdateView": ["GET", "POST"],
    "DeleteView": ["GET", "POST"],
    "LoginView": ["GET", "POST"],
    "PasswordChangeView": ["GET", "POST"],
    "PasswordResetView": ["GET", "POST"],
    "PasswordResetConfirmView": ["GET", "POST"],
    # DRF generics
    "ListAPIView": ["GET"],
    "RetrieveAPIView": ["GET"],
    "CreateAPIView": ["POST"],
    "ListCreateAPIView": ["GET", "POST"],
    "UpdateAPIView": ["PUT", "PATCH"],
    "DestroyAPIView": ["DELETE"],
    "RetrieveUpdateAPIView": ["GET", "PUT", "PATCH"],
    "RetrieveDestroyAPIView": ["GET", "DELETE"],
    "RetrieveUpdateDestroyAPIView": ["GET", "PUT", "PATCH", "DELETE"],
}
DRF_BASES = frozenset(
    {"APIView", "GenericAPIView", "ViewSet", "GenericViewSet", "ViewSetMixin", "ModelViewSet"}
)
VIEWSET_ACTIONS = ("list", "create", "retrieve", "update", "partial_update", "destroy")
VIEWSET_BASE_ACTIONS = {
    "ModelViewSet": set(VIEWSET_ACTIONS),
    "ReadOnlyModelViewSet": {"list", "retrieve"},
    "ListModelMixin": {"list"},
    "CreateModelMixin": {"create"},
    "RetrieveModelMixin": {"retrieve"},
    "UpdateModelMixin": {"update", "partial_update"},
    "DestroyModelMixin": {"destroy"},
}
LIST_ACTION_METHODS = (("list", "GET"), ("create", "POST"))
DETAIL_ACTION_METHODS = (
    ("retrieve", "GET"),
    ("update", "PUT"),
    ("partial_update", "PATCH"),
    ("destroy", "DELETE"),
)
USER_CHECK_ATTRS = frozenset({"is_authenticated", "is_staff", "is_superuser"})
SESSION_ROTATION_CALLS = frozenset({"login", "cycle_key", "flush"})
LOGIN_REQUIRED_MIDDLEWARE = frozenset(
    {
        "django.contrib.auth.middleware.LoginRequiredMiddleware",
        "login_required.middleware.LoginRequiredMiddleware",
    }
)
DEV_SETTINGS_NAMES = frozenset({"dev.py", "local.py", "development.py"})
STATIC_SERVE = "django.views.static.serve"

# Work bounds on hostile url trees: urlconf entries visited, and expression nodes flattened.
_ENTRY_BUDGET = 4 * MAX_ROUTES
_EXPAND_MAX = 50_000
_ANCHOR = "__django_root__.py"  # a file name that only gives resolve_module its directory


def _order(methods: set[str] | list[str]) -> list[str]:
    return [m for m in METHOD_ORDER if m in methods]


def _const_str(node: ast.AST | None, env: dict) -> str | None:
    if node is None:
        return None
    value = const_value(node, env)
    return value if isinstance(value, str) else None


def _const_strs(node: ast.AST | None, env: dict) -> list[str] | None:
    """A literal list/tuple of strings, else None."""
    if node is None:
        return None
    value = const_value(node, env)
    if isinstance(value, list) and all(isinstance(v, str) for v in value):
        return value
    return None


def _ends(dotted: str | None, suffix: str) -> bool:
    return dotted is not None and (dotted == suffix or dotted.endswith("." + suffix))


def _arg(call: ast.Call, index: int, name: str) -> ast.expr | None:
    if len(call.args) > index and not isinstance(call.args[index], ast.Starred):
        return call.args[index]
    return kwarg(call, name)


def _top_statements(tree: ast.Module) -> Iterator[tuple[ast.stmt, bool]]:
    """Module-level statements in source order, descending into ``if`` / ``try`` / ``with``;
    the flag is True under ``if DEBUG:``."""
    stack: list[tuple[ast.stmt, bool]] = [(s, False) for s in reversed(tree.body)]
    while stack:
        node, debug = stack.pop()
        yield node, debug
        children: list[tuple[ast.stmt, bool]] = []
        if isinstance(node, ast.If):
            in_debug = debug or (isinstance(node.test, ast.Name) and node.test.id == "DEBUG")
            children = [(s, in_debug) for s in node.body] + [(s, debug) for s in node.orelse]
        elif isinstance(node, ast.Try | ast.TryStar):
            bodies = [node.body, *(h.body for h in node.handlers), node.orelse, node.finalbody]
            children = [(s, debug) for body in bodies for s in body]
        elif isinstance(node, ast.With | ast.AsyncWith):
            children = [(s, debug) for s in node.body]
        stack.extend(reversed(children))


# --- settings --------------------------------------------------------------------------------


@dataclass
class _Settings:
    file: str
    consts: dict
    values: dict[str, tuple[ast.expr, int, bool]] = field(default_factory=dict)
    middleware: list[tuple[str, int]] | None = None  # None: not a literal list
    installed: list[str] = field(default_factory=list)

    def line(self, name: str) -> int | None:
        entry = self.values.get(name)
        return None if entry is None else entry[1]

    def value(self, name: str) -> object:
        if name not in self.values:
            return NOT_CONST
        return self.consts.get(name, NOT_CONST)

    def rest(self, key: str) -> object:
        """One key of the ``REST_FRAMEWORK`` dict literal, folded, else NOT_CONST."""
        entry = self.values.get("REST_FRAMEWORK")
        if entry is None or not isinstance(entry[0], ast.Dict):
            return NOT_CONST
        node = entry[0]
        for key_node, value_node in zip(node.keys, node.values, strict=True):
            if isinstance(key_node, ast.Constant) and key_node.value == key:
                return const_value(value_node, self.consts)
        return NOT_CONST


def _string_items(node: ast.AST) -> list[tuple[str, int]] | None:
    if not isinstance(node, ast.List | ast.Tuple):
        return None
    return [
        (e.value, e.lineno)
        for e in node.elts
        if isinstance(e, ast.Constant) and isinstance(e.value, str)
    ]


def _read_settings(module: PyModule) -> _Settings:
    st = _Settings(file=module.rel, consts=module.consts)
    for stmt, debug in _top_statements(module.tree):
        if isinstance(stmt, ast.Assign):
            for target in stmt.targets:
                if isinstance(target, ast.Name):
                    st.values[target.id] = (stmt.value, stmt.lineno, debug)
                    if target.id == "MIDDLEWARE":
                        st.middleware = _string_items(stmt.value)
                    elif target.id == "INSTALLED_APPS":
                        st.installed = [v for v, _ in _string_items(stmt.value) or []]
        elif isinstance(stmt, ast.AugAssign) and isinstance(stmt.target, ast.Name):
            items = _string_items(stmt.value) or []
            if stmt.target.id == "MIDDLEWARE" and st.middleware is not None:
                st.middleware.extend(items)
            elif stmt.target.id == "INSTALLED_APPS":
                st.installed.extend(v for v, _ in items)
        elif isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call):
            call = stmt.value
            func = call.func
            if not (isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name)):
                continue
            items: list[tuple[str, int]] = []
            if func.attr in ("append", "insert") and call.args:
                last = call.args[-1]
                if isinstance(last, ast.Constant) and isinstance(last.value, str):
                    items = [(last.value, last.lineno)]
            elif func.attr == "extend" and call.args:
                items = _string_items(call.args[0]) or []
            if func.value.id == "MIDDLEWARE" and st.middleware is not None:
                st.middleware.extend(items)
            elif func.value.id == "INSTALLED_APPS":
                st.installed.extend(v for v, _ in items)
    return st


# --- views -----------------------------------------------------------------------------------


@dataclass
class _View:
    kind: str  # function | class
    handler: str | None
    file: str | None = None
    handler_line: int | None = None
    methods: list[str] | None = None
    drf: bool = False
    auth: list[Evidence] = field(default_factory=list)
    limits: list[Evidence] = field(default_factory=list)
    csrf_exempt: Evidence | None = None
    login_not_required: bool = False
    perm_override: bool = False  # permission_classes given literally on the view
    perm: Evidence | None = None  # explicit auth from permission_classes
    throttle_override: bool = False  # throttle_classes given literally on the view
    throttle: Evidence | None = None
    body: set[str] = field(default_factory=set)
    write_marker: bool = False
    login_handler: bool = False
    markers: set[str] = field(default_factory=set)
    actions: set[str] = field(default_factory=set)  # ViewSet actions
    extra_actions: list[tuple[ast.FunctionDef | ast.AsyncFunctionDef, ast.Call]] = field(
        default_factory=list
    )
    lookup: str = "pk"
    module: PyModule | None = None

    def copy(self) -> _View:
        return replace(
            self,
            auth=list(self.auth),
            limits=list(self.limits),
            body=set(self.body),
            markers=set(self.markers),
            actions=set(self.actions),
            extra_actions=list(self.extra_actions),
        )


def _permissions(view: _View, node: ast.expr, file: str, line: int) -> None:
    """DRF ``permission_classes``: a literal list overrides the global default; anything but
    ``AllowAny`` in it is explicit auth."""
    if not isinstance(node, ast.List | ast.Tuple):
        return
    view.perm_override = True
    view.perm = None
    names: list[str] = []
    for elt in node.elts:
        for sub in ast.walk(elt):
            if isinstance(sub, ast.Name | ast.Attribute):
                name = final_name(sub)
                if name and name != "AllowAny" and not isinstance(sub.ctx, ast.Store):
                    names.append(name)
                break
    if names:
        view.perm = Evidence(names[0], "route", "explicit", file, line)


def _throttles(view: _View, node: ast.expr, file: str, line: int) -> None:
    if not isinstance(node, ast.List | ast.Tuple):
        return
    view.throttle_override = True
    view.throttle = (
        Evidence("throttle_classes", "route", "explicit", file, line) if node.elts else None
    )


def _apply_decorator(view: _View, dec: ast.expr, file: str, line: int, env: dict) -> None:
    name = final_name(dec)
    if name is None:
        return
    call = dec if isinstance(dec, ast.Call) else None
    if name == "method_decorator" and call is not None and call.args:
        first = call.args[0]
        inner = first.elts if isinstance(first, ast.List | ast.Tuple) else [first]
        for item in inner:
            _apply_decorator(view, item, file, line, env)
        return
    if name in AUTH_DECORATORS:
        view.auth.append(Evidence(name, "route", "explicit", file, line))
    elif name == "login_not_required":
        view.login_not_required = True
    elif name == "csrf_exempt":
        view.csrf_exempt = Evidence(name, "route", "explicit", file, line)
    elif name == "require_http_methods":
        methods = _const_strs(call.args[0] if call and call.args else None, env)
        if methods is not None:
            view.methods = _order({m.upper() for m in methods})
    elif name in FUNCTION_METHOD_DECORATORS:
        view.methods = list(FUNCTION_METHOD_DECORATORS[name])
    elif name == "api_view":
        view.drf = True
        methods = _const_strs(_arg(call, 0, "http_method_names") if call else None, env)
        view.methods = _order({m.upper() for m in methods}) if methods else ["GET"]
    elif name == "permission_classes":
        if call is not None and call.args:
            _permissions(view, call.args[0], file, line)
    elif name == "throttle_classes":
        if call is not None and call.args:
            _throttles(view, call.args[0], file, line)
    elif name == "ratelimit" or limit_word(name):
        view.limits.append(Evidence(name, "route", "explicit", file, line))
    elif name not in NOT_AUTH_DECORATORS and auth_word(name):
        view.auth.append(Evidence(name, "route", "heuristic", file, line))


def _is_request_attr(node: ast.Attribute, attr: str) -> bool:
    return node.attr == attr and _ends(dotted_name(node.value), "request")


def _test_exprs(fn: ast.AST) -> Iterator[ast.expr]:
    for node in ast.walk(fn):
        if isinstance(node, ast.If | ast.While | ast.Assert | ast.IfExp):
            yield node.test
        elif isinstance(node, ast.BoolOp):
            yield node
        elif isinstance(node, ast.comprehension):
            yield from node.ifs


def _user_check_line(fn: ast.AST) -> int | None:
    """Line of a ``request.user.is_authenticated|is_staff|is_superuser`` read inside an
    ``if`` / ``assert`` / boolean test (an assignment is not a check)."""
    for test in _test_exprs(fn):
        for node in ast.walk(test):
            if (
                isinstance(node, ast.Attribute)
                and node.attr in USER_CHECK_ATTRS
                and isinstance(node.ctx, ast.Load)
                and _ends(dotted_name(node.value), "request.user")
            ):
                return node.lineno
    return None


def _password_key(node: ast.AST | None) -> bool:
    return (
        isinstance(node, ast.Constant)
        and isinstance(node.value, str)
        and node.value.lower() in PASSWORD_FIELDS
    )


def _login_calls(fn: ast.AST) -> bool:
    return any(
        isinstance(n, ast.Call) and is_login_call(dotted_name(n.func) or "") for n in ast.walk(fn)
    )


def _scan_body(view: _View, fn: ast.FunctionDef | ast.AsyncFunctionDef, module: PyModule) -> None:
    """Body kinds, write markers, session markers, login markers and the user-check
    heuristic of one handler function."""
    json_bodies: set[int] = set()
    for node in ast.walk(fn):
        if isinstance(node, ast.Call):
            dotted = dotted_name(node.func) or ""
            if _ends(dotted, "json.loads") and node.args:
                arg = node.args[0]
                for sub in ast.walk(arg):
                    if isinstance(sub, ast.Attribute) and _is_request_attr(sub, "body"):
                        json_bodies.add(id(sub))
            if isinstance(node.func, ast.Attribute):
                if node.func.attr in WRITE_CALLS:
                    view.write_marker = True
                if node.func.attr == "get" and node.args and _password_key(node.args[0]):
                    view.markers.add("reads_password")
            if final_name(node.func) in SESSION_ROTATION_CALLS:
                view.markers.add("session_rotated")
            if is_login_call(dotted):
                view.login_handler = True
            elif isinstance(node.func, ast.Name) and node.func.id in module.functions:
                callee = module.functions[node.func.id]
                if callee is not fn and _login_calls(callee):
                    view.login_handler = True
        elif isinstance(node, ast.Subscript):
            if _password_key(node.slice) and isinstance(node.ctx, ast.Load):
                view.markers.add("reads_password")
            if isinstance(node.ctx, ast.Store) and _ends(
                dotted_name(node.value), "request.session"
            ):
                view.markers.add("session_write")
    for node in ast.walk(fn):
        if not isinstance(node, ast.Attribute) or not _ends(dotted_name(node.value), "request"):
            continue
        if node.attr == "POST":
            view.body.add("form")
            view.write_marker = True
        elif node.attr == "FILES":
            view.body.add("multipart")
            view.write_marker = True
        elif node.attr == "body":
            view.body.add("json" if id(node) in json_bodies else "raw")
            view.write_marker = True
        elif node.attr in ("GET", "query_params"):
            view.body.add("query")
        elif node.attr == "data":
            view.body.add("json")
    if "reads_password" in view.markers:
        view.login_handler = True
    line = _user_check_line(fn)
    if line is not None:
        view.auth.append(Evidence("user_check", "route", "heuristic", module.rel, line))


# --- the walk ---------------------------------------------------------------------------------


@dataclass(frozen=True)
class _Ref:
    kind: str  # def | class | assign | module
    module: PyModule
    node: ast.AST | None = None
    name: str = ""
    line: int = 0


@dataclass(frozen=True)
class _Acc:
    """The route prefix so far: raw route text after the last unknown piece."""

    raw: str = ""
    known: bool = True
    pattern: bool = False

    def join(self, piece: str | None, *, pattern: bool) -> _Acc:
        if piece is None:
            return _Acc("", False, self.pattern or pattern)
        return _Acc(self.raw + piece, self.known, self.pattern or pattern)


@dataclass
class _UrlConf:
    module: PyModule
    entries: list[ast.expr]
    line: int | None  # first ``urlpatterns =`` line
    variables: dict[str, ast.expr] = field(default_factory=dict)


class _Walker:
    def __init__(self, root: AppRoot, corpus: Corpus, edge: Edge) -> None:
        self.root = root
        self.corpus = corpus
        self.edge = edge
        self.app = App(
            id=app_id_for(FRAMEWORK, root.root),
            framework=FRAMEWORK,
            root=root.root,
            entry_file=root.entry_file,
            entry_line=root.entry_line,
        )
        self.routes: list[Route] = []
        self.sites: list[Site] = []
        self.budget = _ENTRY_BUDGET
        self.settings: _Settings | None = None
        self.lrm: Evidence | None = None
        self.drf_perms: Evidence | None = None
        self.drf_throttle: Evidence | None = None
        self.axes: Evidence | None = None
        self.csrf: State = State("unknown")
        self._confs: dict[str, _UrlConf] = {}
        self._views: dict[tuple[str, int, str], _View] = {}
        self.included: set[str] = set()

    # -- module resolution ----------------------------------------------------------------

    def _module(self, dotted: str, importing: str, level: int = 0) -> PyModule | None:
        if level == 0 and not dotted:
            return None
        rel = resolve_module(
            dotted, importing, level=level, app_root=self.root.root, known=self.corpus.py
        )
        return None if rel is None else self.corpus.py.get(rel)

    def _anchor(self) -> str:
        root = self.root.root.strip("/")
        return _ANCHOR if root in (".", "") else f"{root}/{_ANCHOR}"

    def _local(self, module: PyModule, name: str) -> _Ref | None:
        if name in module.functions:
            return _Ref("def", module, module.functions[name], name)
        if name in module.classes:
            return _Ref("class", module, module.classes[name], name)
        if name in module.assigns:
            call, line = module.assigns[name]
            return _Ref("assign", module, call, name, line)
        return None

    def _descend(
        self, importing: str, base: str, level: int, rest: list[str], hops: int
    ) -> _Ref | None:
        """The longest prefix of ``base.rest`` that is a module, then the rest inside it."""
        for k in range(len(rest), -1, -1):
            mod = self._module(".".join(p for p in (base, *rest[:k]) if p), importing, level)
            if mod is None:
                continue
            tail = rest[k:]
            if not tail:
                return _Ref("module", mod)
            return self.resolve(mod, ".".join(tail), hops)
        return None

    def resolve(self, module: PyModule, dotted: str, hops: int = IMPORT_HOPS) -> _Ref | None:
        """What a dotted name in ``module`` refers to, following at most ``hops`` imports."""
        parts = dotted.split(".")
        head, rest = parts[0], parts[1:]
        local = self._local(module, head)
        if local is not None:
            return local if not rest else None
        imp = module.imports.get(head)
        if imp is None or hops <= 0:
            return None
        if imp.name is None:  # import a.b (binds a) / import a.b as c
            return self._descend(module.rel, imp.module, 0, rest, hops - 1)
        sub = ".".join(p for p in (imp.module, imp.name) if p)
        found = self._descend(module.rel, sub, imp.level, rest, hops - 1)
        if found is not None:
            return found
        owner = self._module(imp.module, module.rel, imp.level)
        if owner is None:
            return None
        return self.resolve(owner, ".".join([imp.name, *rest]), hops - 1)

    def _qualified(self, module: PyModule, dotted: str) -> str:
        """The import-qualified name of a dotted reference (``serve`` from
        ``from django.views.static import serve`` → ``django.views.static.serve``)."""
        head, _, rest = dotted.partition(".")
        imp = module.imports.get(head)
        if imp is None or imp.level:
            return dotted
        if imp.name is None:
            return ".".join(p for p in (imp.module, rest) if p)
        return ".".join(p for p in (imp.module, imp.name, rest) if p)

    # -- settings -------------------------------------------------------------------------

    def _settings_module(self) -> PyModule | None:
        candidates = [
            self.corpus.py[rel]
            for rel in self.corpus.under(self.root.root)
            if rel in self.corpus.py and "INSTALLED_APPS" in self.corpus.texts.get(rel, "")
        ]
        candidates = [m for m in candidates if _assigns_name(m, "INSTALLED_APPS")]
        if not candidates:
            return None
        named = self._settings_from_manage()
        if named is not None and named in candidates:
            return named
        with_urlconf = [m for m in candidates if "ROOT_URLCONF" in m.consts]
        return (with_urlconf or candidates)[0]

    def _settings_from_manage(self) -> PyModule | None:
        manage = self.corpus.py.get(self.root.entry_file)
        if manage is None or not self.root.entry_file.endswith("manage.py"):
            return None
        for node in ast.walk(manage.tree):
            if (
                isinstance(node, ast.Call)
                and len(node.args) >= 2
                and isinstance(node.args[0], ast.Constant)
                and node.args[0].value == "DJANGO_SETTINGS_MODULE"
                and isinstance(node.args[1], ast.Constant)
                and isinstance(node.args[1].value, str)
            ):
                return self._module(node.args[1].value, self._anchor())
        return None

    def read_settings(self) -> None:
        module = self._settings_module()
        if module is None:
            return
        st = self.settings = _read_settings(module)
        if st.middleware is not None:
            csrf = next((ln for name, ln in st.middleware if _ends(name, "CsrfViewMiddleware")), 0)
            if csrf:
                ev = Evidence("CsrfViewMiddleware", "middleware", "explicit", st.file, csrf)
                self.csrf = State("protected", [ev])
            else:
                self.csrf = State("off")
            for name, line in st.middleware:
                if name in LOGIN_REQUIRED_MIDDLEWARE and self.lrm is None:
                    self.lrm = Evidence(
                        "LoginRequiredMiddleware", "middleware", "explicit", st.file, line
                    )
                if _ends(name, "AxesMiddleware") and self.axes is None:
                    if any(a == "axes" or a.startswith("axes.") for a in st.installed):
                        self.axes = Evidence("axes", "middleware", "explicit", st.file, line)
        rest_line = st.line("REST_FRAMEWORK")
        perms = st.rest("DEFAULT_PERMISSION_CLASSES")
        if (
            rest_line
            and isinstance(perms, list)
            and perms
            and not any(isinstance(p, str) and _ends(p, "AllowAny") for p in perms)
        ):
            self.drf_perms = Evidence(
                "DEFAULT_PERMISSION_CLASSES", "app", "explicit", st.file, rest_line
            )
        throttles = st.rest("DEFAULT_THROTTLE_CLASSES")
        rates = st.rest("DEFAULT_THROTTLE_RATES")
        if rest_line and isinstance(throttles, list) and throttles and isinstance(rates, dict):
            if rates:
                self.drf_throttle = Evidence(
                    "DEFAULT_THROTTLE_CLASSES", "app", "explicit", st.file, rest_line
                )
        self.app.guards = [e for e in (self.lrm, self.drf_perms) if e is not None]
        self.app.limiters = [self.drf_throttle] if self.drf_throttle else []
        self.app.csrf_global = self.csrf.state
        self._settings_sites(st)

    def _site(self, kind: str, line: int, data: dict) -> None:
        assert self.settings is not None
        self.sites.append(Site(kind, self.settings.file, line, self.app.id, FRAMEWORK, data))

    def _settings_sites(self, st: _Settings) -> None:
        hosts = st.value("ALLOWED_HOSTS")
        wildcard = isinstance(hosts, list) and "*" in hosts
        debug_line = st.line("DEBUG")
        if debug_line and truthy(st.value("DEBUG")) is True:
            self._site(
                "debug",
                debug_line,
                {
                    "value": True,
                    "binds_all": False,
                    "source": "settings",
                    "allowed_hosts_wildcard": wildcard,
                },
            )
        hosts_line = st.line("ALLOWED_HOSTS")
        if wildcard and hosts_line:
            self._site("allowed_hosts", hosts_line, {"wildcard": True})
        self._cookie_site(st)
        age = st.value("SESSION_COOKIE_AGE")
        age_line = st.line("SESSION_COOKIE_AGE")
        if age_line and isinstance(age, int | float) and not isinstance(age, bool):
            self._site(
                "session_lifetime", age_line, {"setting": "SESSION_COOKIE_AGE", "seconds": age}
            )
        for name in ("CORS_ALLOW_ALL_ORIGINS", "CORS_ORIGIN_ALLOW_ALL"):
            line = st.line(name)
            if line and truthy(st.value(name)) is True:
                credentials = truthy(st.value("CORS_ALLOW_CREDENTIALS")) is True
                data = (
                    {"mode": "reflect", "credentials": True}
                    if credentials
                    else {"mode": "star", "credentials": False}
                )
                self._site("cors", line, data)
                break

    def _cookie_site(self, st: _Settings) -> None:
        offending: list[dict] = []
        for setting in ("SESSION_COOKIE_SECURE", "SESSION_COOKIE_HTTPONLY", "CSRF_COOKIE_SECURE"):
            value, line = st.value(setting), st.line(setting)
            if line and truthy(value) is False:
                offending.append(
                    {
                        "setting": setting,
                        "value": value,
                        "expected": True,
                        "line": line,
                        "explicit": True,
                    }
                )
        samesite, line = st.value("SESSION_COOKIE_SAMESITE"), st.line("SESSION_COOKIE_SAMESITE")
        if line and (samesite is None or (isinstance(samesite, str) and samesite == "None")):
            offending.append(
                {
                    "setting": "SESSION_COOKIE_SAMESITE",
                    "value": samesite,
                    "expected": "Lax",
                    "line": line,
                    "explicit": True,
                }
            )
        if not offending:
            return
        offending.sort(key=lambda s: s["line"])
        base = st.file.rsplit("/", 1)[-1]
        # dev: a dev settings module, or every offending setting sits under `if DEBUG:`.
        dev = base in DEV_SETTINGS_NAMES or all(st.values[s["setting"]][2] for s in offending)
        self._site(
            "cookie_config",
            offending[0]["line"],
            {"lib": FRAMEWORK, "settings": offending, "dev": dev},
        )

    # -- url confs ------------------------------------------------------------------------

    def urlconf(self, module: PyModule) -> _UrlConf:
        cached = self._confs.get(module.rel)
        if cached is not None:
            return cached
        variables: dict[str, ast.expr] = {}
        for stmt, _ in _top_statements(module.tree):
            if isinstance(stmt, ast.Assign):
                for target in stmt.targets:
                    if isinstance(target, ast.Name) and target.id != "urlpatterns":
                        variables[target.id] = stmt.value
        entries: list[ast.expr] = []
        line: int | None = None
        for stmt, _ in _top_statements(module.tree):
            if isinstance(stmt, ast.Assign | ast.AnnAssign) and stmt.value is not None:
                targets = stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]
                if any(isinstance(t, ast.Name) and t.id == "urlpatterns" for t in targets):
                    entries = self._expand(stmt.value, variables, entries)
                    line = line or stmt.lineno
            elif isinstance(stmt, ast.AugAssign) and isinstance(stmt.op, ast.Add):
                if isinstance(stmt.target, ast.Name) and stmt.target.id == "urlpatterns":
                    entries = entries + self._expand(stmt.value, variables, entries)
            elif isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call):
                func = stmt.value.func
                if (
                    isinstance(func, ast.Attribute)
                    and isinstance(func.value, ast.Name)
                    and func.value.id == "urlpatterns"
                    and stmt.value.args
                ):
                    arg = stmt.value.args[-1]
                    if func.attr == "append":
                        entries = entries + self._expand(ast.List([arg]), variables, entries)
                    elif func.attr == "extend":
                        entries = entries + self._expand(arg, variables, entries)
        conf = self._confs[module.rel] = _UrlConf(module, entries, line, variables)
        return conf

    def _expand(
        self, expr: ast.expr, variables: dict[str, ast.expr], current: list[ast.expr]
    ) -> list[ast.expr]:
        """Flatten a pattern-list expression into its ``path(...)`` / ``X.urls`` entries."""
        out: list[ast.expr] = []
        stack: list[ast.expr] = [expr]
        seen: set[str] = set()
        steps = 0
        while stack and steps < _EXPAND_MAX:
            steps += 1
            node = stack.pop()
            if isinstance(node, ast.List | ast.Tuple):
                stack.extend(reversed(node.elts))
            elif isinstance(node, ast.Starred):
                stack.append(node.value)
            elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
                stack.extend((node.right, node.left))
            elif isinstance(node, ast.Name):
                if node.id == "urlpatterns":
                    out.extend(current)
                elif node.id in variables and node.id not in seen:
                    seen.add(node.id)
                    stack.append(variables[node.id])
            elif isinstance(node, ast.Call):
                name = final_name(node.func)
                if name in URL_FUNCS:
                    out.append(node)
                elif name in PATTERN_PASSTHROUGH:
                    stack.extend(reversed([a for a in node.args if isinstance(a, ast.expr)]))
            elif isinstance(node, ast.Attribute) and node.attr == "urls":
                out.append(node)
        return out

    def walk(
        self, conf: _UrlConf, acc: _Acc, depth: int, chain: tuple[str, ...], entries=None
    ) -> None:
        for entry in conf.entries if entries is None else entries:
            if self.budget <= 0 or len(self.routes) > MAX_ROUTES:
                return
            self.budget -= 1
            if isinstance(entry, ast.Attribute):
                self._router(conf.module, entry, acc, depth)
            elif isinstance(entry, ast.Call):
                self._entry(conf, entry, acc, depth, chain)

    def _entry(
        self, conf: _UrlConf, call: ast.Call, acc: _Acc, depth: int, chain: tuple[str, ...]
    ) -> None:
        module = conf.module
        pattern = final_name(call.func) != "path"
        route_node = _arg(call, 0, "regex" if pattern else "route")
        view_node = _arg(call, 1, "view")
        if view_node is None:
            return
        piece = _const_str(route_node, module.consts)
        if piece is not None and pattern:
            piece = piece if not acc.raw else piece.removeprefix("^")
        here = acc.join(piece, pattern=pattern)
        line = call.lineno
        if isinstance(view_node, ast.Call) and final_name(view_node.func) == "include":
            self._include(conf, view_node, here, depth, chain)
        elif isinstance(view_node, ast.Tuple):
            self._include_target(conf, view_node, here, depth, chain)
        elif isinstance(view_node, ast.Attribute) and _ends(dotted_name(view_node), "site.urls"):
            self._admin(module, here, line, depth)
        elif isinstance(view_node, ast.Attribute) and view_node.attr == "urls":
            self._router(module, view_node, here, depth)
        else:
            self._view_route(module, call, view_node, here, line, depth)

    def _include(
        self, conf: _UrlConf, call: ast.Call, acc: _Acc, depth: int, chain: tuple[str, ...]
    ) -> None:
        target = _arg(call, 0, "arg")
        if target is not None:
            self._include_target(conf, target, acc, depth, chain)

    def _include_target(
        self, conf: _UrlConf, target: ast.expr, acc: _Acc, depth: int, chain: tuple[str, ...]
    ) -> None:
        module = conf.module
        if isinstance(target, ast.Tuple) and target.elts:
            target = target.elts[0]
        if isinstance(target, ast.Attribute) and target.attr == "urls":
            self._router(module, target, acc, depth + 1)
            return
        if isinstance(target, ast.List | ast.Tuple | ast.BinOp) or (
            isinstance(target, ast.Name) and target.id in conf.variables
        ):
            # An inline pattern list is one include level too, so a list that includes
            # itself stops at INCLUDE_DEPTH like a module cycle would.
            if depth + 1 <= INCLUDE_DEPTH:
                entries = self._expand(target, conf.variables, [])
                self.walk(conf, acc, depth + 1, chain, entries)
            return
        included: PyModule | None = None
        text = _const_str(target, module.consts)
        if text is not None:
            included = self._module(text, module.rel)
        else:
            dotted = dotted_name(target)
            if dotted is not None and dotted.endswith(".urlpatterns"):
                dotted = dotted.rsplit(".", 1)[0]
            ref = self.resolve(module, dotted) if dotted else None
            if ref is not None and ref.kind == "module":
                included = ref.module
            elif ref is not None and ref.kind == "assign" and ref.name:
                self._router_named(ref, acc, depth + 1)
                return
        if included is None or included.rel in chain or depth + 1 > INCLUDE_DEPTH:
            return
        self.included.add(included.rel)
        self.walk(self.urlconf(included), acc, depth + 1, (*chain, included.rel))

    # -- routes ---------------------------------------------------------------------------

    def _path(self, acc: _Acc) -> tuple[str, str, str]:
        """(path, path used for the route classes, path_status)."""
        if acc.pattern:
            raw = acc.raw if acc.known else f"{UNKNOWN_PREFIX}/{acc.raw}"
            verbatim = strip_controls(raw, MAX_PATH)
            return verbatim, django_path(raw.replace("^", "").replace("$", "")), "pattern"
        if not acc.known:
            path = django_path(f"{UNKNOWN_PREFIX}/{acc.raw}")
            return path, path, "prefix_unknown"
        path = django_path(acc.raw)
        return path, path, "resolved"

    def _emit(
        self,
        view: _View,
        acc: _Acc,
        *,
        methods: list[str],
        file: str,
        line: int,
        depth: int,
        handler: str | None = None,
        handler_line: int | None = None,
        auth: State | None = None,
        force_class: str | None = None,
    ) -> Route:
        path, class_path, status = self._path(acc)
        app_auth: list[Evidence] = []
        if self.lrm is not None and view.kind == "function" and not view.login_not_required:
            app_auth.append(self.lrm)
        if self.drf_perms is not None and view.drf and not view.perm_override:
            app_auth.append(self.drf_perms)
        if auth is None:
            local = [*view.auth, *([view.perm] if view.perm else [])]
            auth = resolve_auth(local, [], app_auth, unknown=False, edge=self.edge.auth)
        provisional = make_route(
            self.app,
            methods=methods,
            path=class_path,
            path_status=status,
            handler=handler if handler is not None else view.handler,
            file=file,
            line=line,
            handler_line=handler_line if handler_line is not None else view.handler_line,
            auth=auth,
            rate_limit=State("none"),
            csrf=State("unknown"),
            body=_order_body(view.body),
            write_marker=view.write_marker,
            login_handler=view.login_handler,
            markers=view.markers,
            via_import=depth > 0,
        )
        login_like = "login" in provisional.classes or view.login_handler
        router_limits = [self.axes] if self.axes is not None and login_like else []
        app_limits: list[Evidence] = []
        if self.drf_throttle is not None and view.drf and not view.throttle_override:
            app_limits.append(self.drf_throttle)
        provisional.rate_limit = resolve_limit(
            [*view.limits, *([view.throttle] if view.throttle else [])],
            router_limits,
            app_limits,
            exempt=False,
            edge=self.edge.limit,
        )
        if view.csrf_exempt is not None:
            provisional.csrf = State("exempt", [view.csrf_exempt])
        else:
            provisional.csrf = State(self.csrf.state, list(self.csrf.evidence))
        if force_class is not None and force_class not in provisional.classes:
            wanted = {*provisional.classes, force_class}
            provisional.classes = [c for c in CLASSES if c in wanted]
        if status == "pattern":
            provisional.path = path
        self.routes.append(provisional)
        return provisional

    def _admin(self, module: PyModule, acc: _Acc, line: int, depth: int) -> None:
        view = _View(kind="admin", handler="admin.site.urls")
        auth = State("explicit", [Evidence("django_admin", "route", "explicit", module.rel, line)])
        self._emit(
            view,
            acc.join("*", pattern=False),
            methods=["*"],
            file=module.rel,
            line=line,
            depth=depth,
            auth=auth,
            force_class="admin",
        )

    def _view_route(
        self,
        module: PyModule,
        call: ast.Call,
        view_node: ast.expr,
        acc: _Acc,
        line: int,
        depth: int,
    ) -> None:
        wrappers: list[ast.expr] = []
        node: ast.expr | None = view_node
        while isinstance(node, ast.Call) and not (
            isinstance(node.func, ast.Attribute) and node.func.attr == "as_view"
        ):
            wrappers.append(node.func)
            node = node.args[0] if node.args else None
            if len(wrappers) > 32:
                node = None
        if isinstance(node, ast.Call):  # Cls.as_view(...)
            dotted = dotted_name(node.func.value) if isinstance(node.func, ast.Attribute) else None
            view = self._class_view(module, dotted)
            mapping = node.args[0] if node.args else None
            if isinstance(mapping, ast.Dict):  # ViewSet.as_view({"get": "list"})
                keys = [k.value for k in mapping.keys if isinstance(k, ast.Constant)]
                methods = {k.upper() for k in keys if isinstance(k, str)}
                view.methods = _order(methods) or view.methods
        else:
            dotted = dotted_name(node) if node is not None else None
            view = self._function_view(module, dotted)
        for wrapper in reversed(wrappers):
            _apply_decorator(view, wrapper, module.rel, line, module.consts)
        methods = view.methods or ["*"]
        route = self._emit(view, acc, methods=methods, file=module.rel, line=line, depth=depth)
        if dotted is not None and self._qualified(module, dotted) == STATIC_SERVE:
            if _show_indexes(call):
                self.sites.append(
                    Site(
                        "static",
                        module.rel,
                        line,
                        self.app.id,
                        FRAMEWORK,
                        {"mount": route.path, "reason": "show_indexes"},
                    )
                )

    def _function_view(self, module: PyModule, dotted: str | None) -> _View:
        ref = self.resolve(module, dotted) if dotted else None
        if ref is not None and ref.kind == "class":
            return self._class_facts(ref).copy()
        if ref is None or ref.kind != "def":
            handler = dotted.rsplit(".", 1)[-1] if dotted else None
            return _View(kind="function", handler=handler)
        return self._function_facts(ref).copy()

    def _class_view(self, module: PyModule, dotted: str | None) -> _View:
        ref = self.resolve(module, dotted) if dotted else None
        if ref is None or ref.kind != "class":
            name = dotted.rsplit(".", 1)[-1] if dotted else None
            view = _View(kind="class", handler=name)
            if name is not None:
                view.methods = GENERIC_METHODS.get(name)
                view.drf = _is_drf({name})
                view.actions = set(VIEWSET_BASE_ACTIONS.get(name, set()))
            return view
        return self._class_facts(ref).copy()

    def _function_facts(self, ref: _Ref) -> _View:
        fn = ref.node
        assert isinstance(fn, ast.FunctionDef | ast.AsyncFunctionDef)
        key = (ref.module.rel, fn.lineno, fn.name)
        cached = self._views.get(key)
        if cached is not None:
            return cached
        view = _View(
            kind="function",
            handler=fn.name,
            file=ref.module.rel,
            handler_line=fn.lineno,
            module=ref.module,
        )
        for dec in fn.decorator_list:
            _apply_decorator(view, dec, ref.module.rel, dec.lineno, ref.module.consts)
        _scan_body(view, fn, ref.module)
        self._views[key] = view
        return view

    def _class_facts(self, ref: _Ref) -> _View:
        cls = ref.node
        assert isinstance(cls, ast.ClassDef)
        key = (ref.module.rel, cls.lineno, cls.name)
        cached = self._views.get(key)
        if cached is not None:
            return cached
        view = _View(
            kind="class",
            handler=cls.name,
            file=ref.module.rel,
            handler_line=cls.lineno,
            module=ref.module,
        )
        defs: dict[str, tuple[ast.FunctionDef | ast.AsyncFunctionDef, PyModule]] = {}
        bases: set[str] = set()
        attrs: dict[str, tuple[ast.expr, PyModule, int]] = {}
        decorators: list[tuple[ast.expr, PyModule]] = []
        stack: list[tuple[PyModule, ast.ClassDef, int]] = [(ref.module, cls, 0)]
        seen: set[tuple[str, int]] = set()
        while stack:
            mod, node, hops = stack.pop(0)
            if (mod.rel, node.lineno) in seen:
                continue
            seen.add((mod.rel, node.lineno))
            decorators.extend((d, mod) for d in node.decorator_list)
            for stmt in node.body:
                if isinstance(stmt, ast.FunctionDef | ast.AsyncFunctionDef):
                    defs.setdefault(stmt.name, (stmt, mod))
                elif isinstance(stmt, ast.Assign):
                    for target in stmt.targets:
                        if isinstance(target, ast.Name):
                            attrs.setdefault(target.id, (stmt.value, mod, stmt.lineno))
            for base in node.bases:
                name = final_name(base)
                if name is None:
                    continue
                bases.add(name)
                dotted = dotted_name(base)
                if name in AUTH_MIXINS:
                    view.auth.append(Evidence(name, "route", "explicit", mod.rel, node.lineno))
                if hops < IMPORT_HOPS and dotted:
                    found = self.resolve(mod, dotted)
                    if found is not None and found.kind == "class":
                        assert isinstance(found.node, ast.ClassDef)
                        stack.append((found.module, found.node, hops + 1))
        view.drf = _is_drf(bases)
        methods = {m.upper() for m in VIEW_METHODS if m in defs}
        for base in bases:
            methods.update(GENERIC_METHODS.get(base, ()))
        view.methods = _order(methods) or None
        view.actions = {a for a in VIEWSET_ACTIONS if a in defs}
        for base in bases:
            view.actions.update(VIEWSET_BASE_ACTIONS.get(base, set()))
        for dec, mod in decorators:
            _apply_decorator(view, dec, mod.rel, dec.lineno, mod.consts)
        for name, (fn, mod) in defs.items():
            action = next(
                (
                    d
                    for d in fn.decorator_list
                    if isinstance(d, ast.Call) and final_name(d) == "action"
                ),
                None,
            )
            if action is not None:
                view.extra_actions.append((fn, action))
            elif name == "dispatch" or name in VIEW_METHODS or name in VIEWSET_ACTIONS:
                for dec in fn.decorator_list:
                    _apply_decorator(view, dec, mod.rel, dec.lineno, mod.consts)
            _scan_body(view, fn, mod)
        if "permission_classes" in attrs:
            node, mod, line = attrs["permission_classes"]
            _permissions(view, node, mod.rel, line)
        if "throttle_classes" in attrs:
            node, mod, line = attrs["throttle_classes"]
            _throttles(view, node, mod.rel, line)
        if "lookup_field" in attrs:
            node, mod, _ = attrs["lookup_field"]
            lookup = _const_str(node, mod.consts)
            if lookup and lookup.isidentifier():
                view.lookup = lookup
        self._views[key] = view
        return view

    # -- DRF routers ----------------------------------------------------------------------

    def _router(self, module: PyModule, expr: ast.Attribute, acc: _Acc, depth: int) -> None:
        dotted = dotted_name(expr.value)
        ref = self.resolve(module, dotted) if dotted else None
        if ref is not None and ref.kind == "assign":
            self._router_named(ref, acc, depth)

    def _router_named(self, ref: _Ref, acc: _Acc, depth: int) -> None:
        call = ref.node
        if not isinstance(call, ast.Call) or not (final_name(call) or "").endswith("Router"):
            return
        slash_node = kwarg(call, "trailing_slash")
        slash = "" if slash_node is not None and truthy(const_value(slash_node)) is False else "/"
        module = ref.module
        for reg in module.calls:
            func = reg.func
            if not (
                isinstance(func, ast.Attribute)
                and func.attr == "register"
                and isinstance(func.value, ast.Name)
                and func.value.id == ref.name
            ):
                continue
            if self.budget <= 0 or len(self.routes) > MAX_ROUTES:
                return
            self.budget -= 1
            prefix = _const_str(_arg(reg, 0, "prefix"), module.consts)
            if prefix is not None:
                prefix = prefix.removeprefix("^").rstrip("/")
            target = _arg(reg, 1, "viewset")
            dotted = dotted_name(target) if target is not None else None
            view = self._class_view(module, dotted)
            self._viewset_routes(view, acc, prefix, slash, module.rel, reg.lineno, depth)

    def _viewset_routes(
        self,
        view: _View,
        acc: _Acc,
        prefix: str | None,
        slash: str,
        file: str,
        line: int,
        depth: int,
    ) -> None:
        def at(*parts: str) -> _Acc:
            if prefix is None:
                return acc.join(None, pattern=False).join("/".join(parts) + slash, pattern=False)
            return acc.join("/".join((prefix, *parts)) + slash, pattern=False)

        known = bool(view.actions) or view.handler_line is not None
        list_methods = [m for a, m in LIST_ACTION_METHODS if a in view.actions]
        detail_methods = [m for a, m in DETAIL_ACTION_METHODS if a in view.actions]
        if not known:
            list_methods = detail_methods = ["*"]
        detail = f"<{view.lookup}>"
        common = {"file": file, "line": line, "depth": depth}
        if list_methods:
            self._emit(view, at(), methods=list_methods, **common)
        if detail_methods:
            self._emit(view, at(detail), methods=detail_methods, **common)
        consts = view.module.consts if view.module is not None else {}
        for fn, action in view.extra_actions:
            extra = view.copy()
            extra.actions = set()
            env_file = view.file or file
            perms = kwarg(action, "permission_classes")
            if perms is not None:
                _permissions(extra, perms, env_file, action.lineno)
            throttles = kwarg(action, "throttle_classes")
            if throttles is not None:
                _throttles(extra, throttles, env_file, action.lineno)
            for dec in fn.decorator_list:
                if dec is not action:
                    _apply_decorator(extra, dec, env_file, dec.lineno, consts)
            is_detail = truthy(const_value(kwarg(action, "detail") or ast.Constant(False))) is True
            names = _const_strs(kwarg(action, "methods"), consts)
            methods = _order({m.upper() for m in names}) if names else ["GET"]
            url_path = _const_str(kwarg(action, "url_path"), consts) or fn.name
            parts = (detail, url_path) if is_detail else (url_path,)
            self._emit(
                extra,
                at(*parts),
                methods=methods or ["GET"],
                handler=f"{view.handler}.{fn.name}",
                handler_line=fn.lineno,
                **common,
            )


def _order_body(body: set[str]) -> list[str]:
    return [b for b in BODY_KINDS if b in body]


def _is_drf(bases: set[str]) -> bool:
    return any(
        b in DRF_BASES or b in VIEWSET_BASE_ACTIONS or b.endswith(("APIView", "ViewSet"))
        for b in bases
        if not b.endswith("Mixin")
    )


def _assigns_name(module: PyModule, name: str) -> bool:
    for stmt, _ in _top_statements(module.tree):
        if isinstance(stmt, ast.Assign) and any(
            isinstance(t, ast.Name) and t.id == name for t in stmt.targets
        ):
            return True
    return False


def _show_indexes(call: ast.Call) -> bool:
    """``path(..., serve, {"show_indexes": True})`` (third argument or ``kwargs=``)."""
    options = _arg(call, 2, "kwargs")
    if not isinstance(options, ast.Dict):
        return False
    for key, value in zip(options.keys, options.values, strict=True):
        if isinstance(key, ast.Constant) and key.value == "show_indexes":
            return isinstance(value, ast.Constant) and value.value is True
    return False


def adapt(root: AppRoot, corpus: Corpus, edge: Edge) -> AdapterResult:
    """Routes, the app record and settings sites of one Django app root (spec §5.3.3)."""
    walker = _Walker(root, corpus, edge)
    walker.read_settings()
    root_conf: _UrlConf | None = None
    st = walker.settings
    urlconf = _const_str_value(st.consts.get("ROOT_URLCONF")) if st is not None else None
    if urlconf is not None and st is not None:
        module = walker._module(urlconf, walker._anchor()) or walker._module(urlconf, st.file)
        if module is not None:
            root_conf = walker.urlconf(module)
    if root_conf is not None:
        walker.walk(root_conf, _Acc(), 0, (root_conf.module.rel,))
        entry = root_conf
    else:
        entry = _walk_every_urls(walker)
    if entry is not None and entry.line is not None:
        walker.app.entry_file = entry.module.rel
        walker.app.entry_line = entry.line
    return AdapterResult(app=walker.app, routes=walker.routes, sites=walker.sites)


def _const_str_value(value: object) -> str | None:
    return value if isinstance(value, str) else None


def _walk_every_urls(walker: _Walker) -> _UrlConf | None:
    """No usable ``ROOT_URLCONF``: every ``urls.py`` under the root is a root unless another
    one includes it. Returns the first kept root (the app's entry)."""
    confs = [
        walker.urlconf(walker.corpus.py[rel])
        for rel in walker.corpus.under(walker.root.root)
        if rel in walker.corpus.py and rel.rsplit("/", 1)[-1] == "urls.py"
    ]
    confs = [c for c in confs if c.line is not None]
    per_root: list[tuple[_UrlConf, list[Route]]] = []
    for conf in confs:
        start = len(walker.routes)
        walker.walk(conf, _Acc(), 0, (conf.module.rel,))
        per_root.append((conf, walker.routes[start:]))
    kept = [(c, r) for c, r in per_root if c.module.rel not in walker.included] or per_root[:1]
    walker.routes = [route for _, routes in kept for route in routes]
    return kept[0][0] if kept else None
