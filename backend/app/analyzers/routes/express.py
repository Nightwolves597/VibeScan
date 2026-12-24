"""Express routes (spec §5.3.4): apps, routers and mounts across files, middleware in source
order (spec §5.2 Express row) and the app-level settings sites the detectors read.

Everything is read from ``jstok`` tokens. Each file is walked once to collect bindings,
exports, calls and imports; route and ``use`` events are then classified once each, and a walk
over the mount graph combines them in registration order, so the work stays linear in tokens
(a 10,000-route file is one pass plus one record per route). Nothing in the upload is
evaluated: literals are read token by token and numbers folded by a tiny bounded parser.
"""

from __future__ import annotations

import posixpath
from bisect import bisect_left
from collections.abc import Sequence, Set
from dataclasses import dataclass, field, replace
from typing import TYPE_CHECKING

from app.analyzers import limits
from app.analyzers.classify import PASSWORD_FIELDS, WRITE_CALLS, is_login_call
from app.analyzers.guards import auth_word, limit_word, resolve_auth, resolve_limit
from app.analyzers.jstok import Token, match_close, split_call, string_value
from app.analyzers.model import (
    BODY_KINDS,
    EVIDENCE_MAX,
    App,
    Evidence,
    Route,
    Site,
    State,
    app_id_for,
    cap_evidence,
)
from app.analyzers.paths import UNKNOWN_PREFIX, join_paths
from app.analyzers.routes import AdapterResult, make_route

if TYPE_CHECKING:
    from app.analyzers.corpus import Corpus
    from app.analyzers.detect import AppRoot
    from app.analyzers.guards import Edge

FRAMEWORK = "express"
VERBS = ("get", "post", "put", "patch", "delete", "all", "options", "head")
RESOLVE_EXTS = (".js", ".ts", ".mjs", ".cjs", ".jsx", ".tsx")

# Spec §5.2 Express row: explicit chain members by name (``passport.authenticate`` and the
# module-bound ``jwt(`` / ``auth(`` are handled by binding).
EXPLICIT_NAMES = frozenset(
    {
        "requireAuth",
        "ensureAuthenticated",
        "ensureLoggedIn",
        "isAuthenticated",
        "checkJwt",
        "verifyToken",
        "authenticate",
        "expressjwt",
        "requiresAuth",
        "ClerkExpressRequireAuth",
    }
)
AUTH_MODULES = frozenset({"express-jwt", "express-oauth2-jwt-bearer"})
BEARER_STRATEGIES = frozenset({"jwt", "bearer"})
LIMITER_MODULES = (
    "express-rate-limit",
    "express-slow-down",
    "rate-limiter-flexible",
    "express-brute",
)
LIMITER_CALLS = frozenset({"rateLimit", "RateLimit", "slowDown"})
CSRF_MODULES = frozenset({"csurf"})
# Middleware packages that are never a guard even when their name matches AUTH_WORD
# (``session(...)``, ``passport.session()``).
NON_GUARD_MODULES = frozenset(
    {
        "express",
        "express-session",
        "cookie-session",
        "cookie-parser",
        "body-parser",
        "cors",
        "helmet",
        "morgan",
        "compression",
        "serve-index",
        "serve-static",
        "multer",
        "method-override",
        "connect-flash",
        "connect-redis",
        "connect-mongo",
        "passport",
    }
)
NON_GUARD_NAMES = frozenset({"session", "cookieSession", "expressSession"})
PARSERS = {"json": "json", "urlencoded": "form", "raw": "raw", "text": "raw"}
SIGNATURE_IDS = frozenset(
    {
        "constructEvent",
        "construct_event",
        "timingSafeEqual",
        "createHmac",
        "verify_signature",
        "compare_digest",
        "svix",
        "Svix",
    }
)
BIND_ALL_HOSTS = frozenset({"0.0.0.0", "::"})
ACAO = "access-control-allow-origin"
ACAC = "access-control-allow-credentials"
_BLOCK_KEYWORDS = frozenset({"if", "for", "while", "switch", "catch", "with"})
_PATHY_SUFFIXES = ("prefix", "path", "base", "url", "mount", "root")
_ALWAYS_ACCEPT_BLOCKERS = frozenset(
    {
        "if",
        "switch",
        "Error",
        "false",
        "includes",
        "indexOf",
        "test",
        "match",
        "has",
        "some",
        "find",
        "startsWith",
        "endsWith",
        "?",
        "===",
        "!==",
        "==",
        "!=",
    }
)
_MAX_DEPTH = 24  # binding / export resolution steps
_MAX_MOUNT_DEPTH = 16
_MAX_ARRAY_DEPTH = 3
_MAX_DOTTED = 8
_SIG_WINDOW = 32  # tokens allowed for a TypeScript type between `)` and `{` / `=>`
_FOLD_MAX_TOKENS = 64
# Path-conditional guards (a guard whose rejection depends on the request path is scoped to the
# paths it runs for, or unknown): `req.path` / `req.url` are relative to the `use` path,
# `req.originalUrl` is absolute; the rest of the request's path fields are opaque.
_PATH_PROPS: dict[str, bool] = {"path": False, "url": False, "originalUrl": True}
_PATH_OPAQUE = frozenset({"baseUrl", "pathname", "_parsedUrl", "_parsedOriginalUrl"})
_LOOP_KEYWORDS = frozenset({"for", "while", "switch", "with"})
_REJECT_MAX = 32  # rejections walked per body; past it the rest are an unknown scope
_ALIASES_MAX = 64  # locals (and member names) whose value depends on a request path, per body
_INCLUDES_MAX = 32  # literals of an allowlist array
_COPY_DEPTH_MAX = 256  # nested blocks the path-copy tracker follows; past it the guard is unknown
_PATTERN_MAX = 64  # tokens of a destructuring pattern on the left of an `=`
_TYPE_BACK = 16  # tokens between `const <name>:` and the `=` of a TypeScript declaration
_ASSIGN_COMPOUND = frozenset(
    {"||", "&&", "??", "+", "-", "*", "/", "%", "**", "&", "|", "^", "<<", ">>", ">>>"}
)
_DECL_KEYWORDS = frozenset({"const", "let", "var"})
# a line break after / before these never ends a statement (`await\n x`, `}\n else {`)
_NO_END_IDS = frozenset(
    {"await", "new", "typeof", "void", "delete", "in", "of", "instanceof", "yield", "case"}
    | {"const", "let", "var", "return", "throw", "as"}
)
_NO_START_IDS = frozenset({"else", "catch", "finally", "in", "of", "instanceof", "as"})
_SCOPE_WALK_MAX = 4096  # steps of one walk back from a rejection to the body start
_ELSE_WALK_MAX = 256  # steps back from an ``else`` to its ``if``
_SCOPE_BUDGET_FACTOR = 4  # per file: scope steps allowed per token, plus _SCOPE_BUDGET_MIN
_SCOPE_BUDGET_MIN = 50_000
_ROUTE_SPECIAL = frozenset(":*?+()[]{}")
_EQ_OPS = frozenset({"===", "==", "!==", "!="})
_MAX_NUMBER = 10**15
_MAX_ENTRIES = 256  # `use` entries kept along one mount path
_HEADER_ARG_MAX = 64
_ACCEPT_BODY_MAX = 2000
_BODY_BUDGET_FACTOR = 4
_BODY_BUDGET_MIN = 10_000
_WALK_BUDGET_FACTOR = 8
# Mount fan-out bound: routes past this many are not built (the inventory keeps MAX_ROUTES).
ROUTE_BUDGET = 4 * limits.MAX_ROUTES


class _Not:
    """Sentinel: not a literal we read."""


NOT = _Not()


# --- token helpers --------------------------------------------------------------------------


def _p(tokens: Sequence[Token], i: int, value: str) -> bool:
    return 0 <= i < len(tokens) and tokens[i].kind == "punct" and tokens[i].value == value


def _id(tokens: Sequence[Token], i: int, value: str | None = None) -> bool:
    if not (0 <= i < len(tokens)) or tokens[i].kind != "id":
        return False
    return value is None or tokens[i].value == value


def _single_str(tokens: Sequence[Token], s: int, e: int) -> str | None:
    return string_value(tokens[s]) if e - s == 1 else None


def _num(text: str) -> object:
    raw = text.replace("_", "").removesuffix("n")
    try:
        value: float | int = int(raw, 0)
    except ValueError:
        try:
            value = float(raw)
        except ValueError:
            return NOT
    if value != value or abs(value) > _MAX_NUMBER:  # NaN or too large
        return NOT
    return value


def _fold(tokens: Sequence[Token], s: int, e: int) -> object:
    """``+ - * /`` and parentheses over number tokens (``60 * 60 * 1000``), or ``NOT``."""
    if not 0 < e - s <= _FOLD_MAX_TOKENS:
        return NOT
    toks = tokens[s:e]
    for t in toks:
        if t.kind != "num" and not (
            t.kind == "punct" and t.value in ("+", "-", "*", "/", "(", ")")
        ):
            return NOT
    pos = 0

    def atom() -> object:
        nonlocal pos
        if pos >= len(toks):
            return NOT
        t = toks[pos]
        pos += 1
        if t.kind == "num":
            return _num(t.value)
        if t.value == "-":
            v = atom()
            return NOT if v is NOT else -v  # type: ignore[operator]
        if t.value == "(":
            v = expr()
            if pos >= len(toks) or toks[pos].value != ")":
                return NOT
            pos += 1
            return v
        return NOT

    def term() -> object:
        nonlocal pos
        v = atom()
        while v is not NOT and pos < len(toks) and toks[pos].value in ("*", "/"):
            op = toks[pos].value
            pos += 1
            r = atom()
            if r is NOT or (op == "/" and r == 0):
                return NOT
            v = v * r if op == "*" else v / r  # type: ignore[operator]
            if abs(v) > _MAX_NUMBER:  # type: ignore[arg-type]
                return NOT
        return v

    def expr() -> object:
        nonlocal pos
        v = term()
        while v is not NOT and pos < len(toks) and toks[pos].value in ("+", "-"):
            op = toks[pos].value
            pos += 1
            r = term()
            if r is NOT:
                return NOT
            v = v + r if op == "+" else v - r  # type: ignore[operator]
        return v

    value = expr()
    if value is NOT or pos != len(toks):
        return NOT
    if isinstance(value, float) and value.is_integer():
        return int(value)
    return value


def _lit(tokens: Sequence[Token], s: int, e: int) -> object:
    """A literal value: string, number, ``true``/``false``, ``null``/``undefined`` (None),
    ``!0``/``!1``, or folded number arithmetic; else ``NOT``."""
    if e - s == 1:
        t = tokens[s]
        sv = string_value(t)
        if sv is not None:
            return sv
        if t.kind == "num":
            return _num(t.value)
        if t.kind == "id":
            return {"true": True, "false": False, "null": None, "undefined": None}.get(t.value, NOT)
        return NOT
    if e - s == 2 and _p(tokens, s, "!") and tokens[s + 1].kind == "num":
        v = _num(tokens[s + 1].value)
        return NOT if v is NOT else not v
    return _fold(tokens, s, e)


def _expr_end(tokens: Sequence[Token], j: int, n: int, cap: int | None = None) -> int:
    """End (exclusive) of the expression starting at ``j``: a top-level ``, ; ) ] }`` or a line
    break between two value tokens (automatic semicolon insertion). With ``cap``, gives up after
    that many top-level tokens (the returned range is then longer than ``cap``)."""
    k = j
    steps = 0
    while k < n:
        steps += 1
        if cap is not None and steps > cap:
            return k
        t = tokens[k]
        if t.kind == "punct":
            if t.value in (",", ";", ")", "]", "}"):
                return k
            if t.value in ("(", "[", "{"):
                close = match_close(tokens, k)
                if close < 0:
                    return n
                k = close + 1
                continue
        elif (
            k > j
            and t.line > tokens[k - 1].line
            and t.kind in ("id", "num", "str", "tpl")
            and (
                tokens[k - 1].kind in ("id", "num", "str", "tpl", "regex")
                or tokens[k - 1].value in (")", "]", "}")
            )
        ):
            return k
        k += 1
    return n


def _skip_sig(tokens: Sequence[Token], j: int, n: int, want: str) -> int:
    """Index of ``want`` at ``j``, or after a short TypeScript type annotation (``: T``)."""
    if _p(tokens, j, want):
        return j
    if not _p(tokens, j, ":"):
        return -1
    k = j + 1
    stop = min(n, j + _SIG_WINDOW)
    while k < stop:
        t = tokens[k]
        if t.kind == "punct":
            if t.value == want:
                return k
            if t.value in (";", ",", "=>", "=") and t.value != want:
                return -1
            if t.value in ("(", "["):
                close = match_close(tokens, k)
                if close < 0:
                    return -1
                k = close + 1
                continue
        k += 1
    return -1


@dataclass(frozen=True)
class _Func:
    line: int
    name: str | None
    params: tuple[str | None, ...]
    body: tuple[int, int]  # [start, end) of the body tokens, braces excluded; end -1: lazy
    limit: int = 0  # for a lazy (expression) body: where its expression may end at the latest


def _params(tokens: Sequence[Token], open_: int) -> tuple[str | None, ...]:
    out: list[str | None] = []
    for s, _e in split_call(tokens, open_):
        out.append(tokens[s].value if tokens[s].kind == "id" else None)
    return tuple(out)


def _arrow(
    tokens: Sequence[Token], line: int, params: tuple[str | None, ...], arrow: int, n: int
) -> _Func | None:
    b = arrow + 1
    if b >= n:
        return None
    if _p(tokens, b, "{"):
        close = match_close(tokens, b)
        if close < 0:
            return None
        return _Func(line, None, params, (b + 1, close))
    # An expression body's end is found only when the body is read (``_body_range``): the file
    # scan builds a _Func per assignment, and `a=()=>a=()=>…` would make it quadratic.
    return _Func(line, None, params, (b, -1), n)


def _body_range(tokens: Sequence[Token], fn: _Func) -> tuple[int, int]:
    start, end = fn.body
    if end < 0:
        end = _expr_end(tokens, start, fn.limit)
    return start, end


def _single_token_expr(tokens: Sequence[Token], at: int) -> bool:
    """The expression starting at ``at`` is that one token (cheap, never scans ahead)."""
    nxt = at + 1
    if nxt >= len(tokens):
        return True
    t = tokens[nxt]
    if t.kind == "punct":
        return t.value in (";", ",", ")", "]", "}")
    return t.line > tokens[at].line


def _func_at(tokens: Sequence[Token], i: int, n: int) -> _Func | None:
    """The function or arrow function starting at ``i`` (``async`` allowed), else None."""
    if _id(tokens, i, "async"):
        i += 1
    if i >= n:
        return None
    t = tokens[i]
    if t.kind == "id" and t.value == "function":
        j = i + 1
        if _p(tokens, j, "*"):
            j += 1
        name = None
        if _id(tokens, j) and not _p(tokens, j, "("):
            name = tokens[j].value
            j += 1
        if not _p(tokens, j, "("):
            return None
        close = match_close(tokens, j)
        if close < 0:
            return None
        brace = _skip_sig(tokens, close + 1, n, "{")
        if brace < 0:
            return None
        body_end = match_close(tokens, brace)
        if body_end < 0:
            return None
        return _Func(t.line, name, _params(tokens, j), (brace + 1, body_end))
    if t.kind == "punct" and t.value == "(":
        close = match_close(tokens, i)
        if close < 0:
            return None
        arrow = _skip_sig(tokens, close + 1, n, "=>")
        if arrow < 0:
            return None
        return _arrow(tokens, t.line, _params(tokens, i), arrow, n)
    if t.kind == "id" and _p(tokens, i + 1, "=>"):
        return _arrow(tokens, t.line, (t.value,), i + 1, n)
    return None


@dataclass
class _Bind:
    kind: str  # require | call | name | func | object | lit | other
    at: int
    line: int
    spec: str | None = None  # require / call through require('spec')
    members: tuple[str, ...] = ()  # require members (`require('x').a`, `{ a } = require('x')`)
    parts: tuple[str, ...] = ()  # dotted callee or name
    open: int = -1  # call paren or object brace
    func: _Func | None = None


def _expr(tokens: Sequence[Token], j: int, n: int) -> _Bind:
    """The syntactic form of the expression at ``j`` (never evaluated)."""
    if j >= n:
        return _Bind("other", j, 0)
    while _id(tokens, j, "await") or _id(tokens, j, "new"):  # a loop: hostile files repeat them
        if j + 1 >= n:
            return _Bind("other", j, tokens[j].line)
        j += 1
    t = tokens[j]
    line = t.line
    if t.kind == "id" and t.value in ("async", "function") or _p(tokens, j, "("):
        fn = _func_at(tokens, j, n)
        if fn is not None:
            return _Bind("func", j, line, func=fn)
        return _Bind("other", j, line)
    if t.kind == "id" and _p(tokens, j + 1, "=>"):
        fn = _func_at(tokens, j, n)
        return _Bind("func", j, line, func=fn) if fn else _Bind("other", j, line)
    if _p(tokens, j, "{"):
        return _Bind("object", j, line, open=j)
    if t.kind in ("str", "tpl", "num", "regex"):
        return _Bind("lit", j, line)
    if t.kind != "id":
        return _Bind("other", j, line)
    if (
        t.value == "require"
        and _p(tokens, j + 1, "(")
        and j + 3 < n
        and tokens[j + 2].kind == "str"
        and _p(tokens, j + 3, ")")
    ):
        spec = tokens[j + 2].value
        k = j + 4
        members: list[str] = []
        while _p(tokens, k, ".") and _id(tokens, k + 1) and len(members) < _MAX_DOTTED:
            members.append(tokens[k + 1].value)
            k += 2
        if _p(tokens, k, "("):
            return _Bind("call", j, line, spec=spec, members=tuple(members), open=k)
        return _Bind("require", j, line, spec=spec, members=tuple(members))
    parts = [t.value]
    k = j + 1
    while _p(tokens, k, ".") and _id(tokens, k + 1) and len(parts) < _MAX_DOTTED:
        parts.append(tokens[k + 1].value)
        k += 2
    if _p(tokens, k, "("):
        return _Bind("call", j, line, parts=tuple(parts), open=k)
    return _Bind("name", j, line, parts=tuple(parts))


def _object(tokens: Sequence[Token], open_: int) -> tuple[dict[str, tuple[int, int, int]], bool]:
    """Top-level ``key -> (value start, value end, key line)`` of the object literal at
    ``open_``, and whether it has a ``...spread``."""
    props: dict[str, tuple[int, int, int]] = {}
    spread = False
    for s, e in split_call(tokens, open_):
        t = tokens[s]
        if _p(tokens, s, "..."):
            spread = True
            continue
        if t.kind not in ("id", "str", "num"):
            continue
        if s + 1 < e and _p(tokens, s + 1, ":"):
            props.setdefault(t.value, (s + 2, e, t.line))
        elif s + 1 == e and t.kind == "id":
            props.setdefault(t.value, (s, e, t.line))
    return props, spread


@dataclass
class _File:
    rel: str
    tokens: Sequence[Token]
    binds: dict[str, _Bind] = field(default_factory=dict)
    default: _Bind | None = None
    named: dict[str, _Bind] = field(default_factory=dict)
    # (receiver index, receiver, member, paren index, enclosing function id)
    member_calls: list[tuple[int, str, str, int, int]] = field(default_factory=list)
    plain_calls: list[tuple[int, str, int]] = field(default_factory=list)  # (index, callee, paren)
    imports: list[tuple[str, int]] = field(default_factory=list)  # (spec, line)


def _destructure(f: _File, i: int, n: int) -> None:
    """``const { a, b: c } = <rhs>`` at the ``{`` index ``i``."""
    tokens = f.tokens
    close = match_close(tokens, i)
    if close < 0 or not _p(tokens, close + 1, "="):
        return
    rhs = _expr(tokens, close + 2, n)
    for s, e in split_call(tokens, i):
        if not (_id(tokens, s) or tokens[s].kind == "str"):
            continue
        key = tokens[s].value
        local = key
        if s + 2 < e and _p(tokens, s + 1, ":"):
            if not _id(tokens, s + 2):
                continue
            local = tokens[s + 2].value
        line = tokens[s].line
        if rhs.kind == "require":
            bind = _Bind("require", s, line, spec=rhs.spec, members=(*rhs.members, key))
        elif rhs.kind == "name":
            bind = _Bind("name", s, line, parts=(*rhs.parts, key))
        else:
            bind = _Bind("other", s, line)
        f.binds.setdefault(local, bind)


def _import(f: _File, i: int, n: int) -> None:
    tokens = f.tokens
    j = i + 1
    if _p(tokens, j, "("):  # dynamic import()
        return
    if _id(tokens, j, "type") and not (_p(tokens, j + 1, ",") or _id(tokens, j + 1, "from")):
        return
    if j < n and tokens[j].kind == "str":
        f.imports.append((tokens[j].value, tokens[j].line))
        return
    names: list[tuple[str, tuple[str, ...]]] = []
    if _id(tokens, j) and (_p(tokens, j + 1, ",") or _id(tokens, j + 1, "from")):
        names.append((tokens[j].value, ()))
        j += 2 if _p(tokens, j + 1, ",") else 1
    if _p(tokens, j, "*") and _id(tokens, j + 1, "as") and _id(tokens, j + 2):
        names.append((tokens[j + 2].value, ()))
        j += 3
    if _p(tokens, j, "{"):
        close = match_close(tokens, j)
        if close < 0:
            return
        for s, e in split_call(tokens, j):
            if _id(tokens, s, "type") and e - s > 1:
                s += 1
            if not (_id(tokens, s) or tokens[s].kind == "str"):
                continue
            key = tokens[s].value
            local = tokens[s + 2].value if s + 2 < e and _id(tokens, s + 1, "as") else key
            names.append((local, () if key == "default" else (key,)))
        j = close + 1
    if not (_id(tokens, j, "from") and j + 1 < n and tokens[j + 1].kind == "str"):
        return
    spec = tokens[j + 1].value
    f.imports.append((spec, tokens[j + 1].line))
    for local, members in names:
        f.binds.setdefault(local, _Bind("require", i, tokens[i].line, spec=spec, members=members))


def _export(f: _File, i: int, n: int) -> None:
    tokens = f.tokens
    j = i + 1
    if _id(tokens, j, "default"):
        f.default = _expr(tokens, j + 1, n)
        return
    if _id(tokens, j, "const") or _id(tokens, j, "let") or _id(tokens, j, "var"):
        if _id(tokens, j + 1):
            name = tokens[j + 1].value
            f.named.setdefault(name, _Bind("name", j + 1, tokens[j + 1].line, parts=(name,)))
        return
    k = j + 1 if _id(tokens, j, "async") else j
    if _id(tokens, k, "function") and _id(tokens, k + 1):
        name = tokens[k + 1].value
        f.named.setdefault(name, _Bind("name", k + 1, tokens[k + 1].line, parts=(name,)))
        return
    if _p(tokens, j, "{"):
        close = match_close(tokens, j)
        if close < 0:
            return
        spec = None
        if _id(tokens, close + 1, "from") and close + 2 < n and tokens[close + 2].kind == "str":
            spec = tokens[close + 2].value
            f.imports.append((spec, tokens[close + 2].line))
        for s, e in split_call(tokens, j):
            if not _id(tokens, s):
                continue
            key = tokens[s].value
            alias = tokens[s + 2].value if s + 2 < e and _id(tokens, s + 1, "as") else key
            line = tokens[s].line
            if spec is not None:
                members = () if key == "default" else (key,)
                f.named.setdefault(alias, _Bind("require", s, line, spec=spec, members=members))
            else:
                f.named.setdefault(alias, _Bind("name", s, line, parts=(key,)))


def _scan(rel: str, tokens: Sequence[Token]) -> _File:
    """One pass over a file's tokens: bindings, exports, imports and calls."""
    f = _File(rel, tokens)
    n = len(tokens)
    parens: list[int] = []
    last_close = (-1, -1)  # (index of the last `)`, index of its `(`)
    braces: list[bool] = []  # per open `{`: is it a function body
    funcs: list[int] = []  # open function bodies (their `{` index)
    for i in range(n):
        t = tokens[i]
        kind = t.kind
        if kind == "punct":
            v = t.value
            if v == "(":
                parens.append(i)
            elif v == ")":
                last_close = (i, parens.pop() if parens else -1)
            elif v == "{":
                is_fn = False
                if _p(tokens, i - 1, "=>"):
                    is_fn = True
                elif _p(tokens, i - 1, ")") and last_close[0] == i - 1:
                    o = last_close[1]
                    is_fn = not (
                        o > 0
                        and tokens[o - 1].kind == "id"
                        and tokens[o - 1].value in _BLOCK_KEYWORDS
                    )
                braces.append(is_fn)
                if is_fn:
                    funcs.append(i)
            elif v == "}" and braces and braces.pop() and funcs:
                funcs.pop()
            continue
        if kind != "id":
            continue
        if i and tokens[i - 1].kind == "punct" and tokens[i - 1].value in (".", "?."):
            continue
        v = t.value
        if v in ("const", "let", "var"):
            if _p(tokens, i + 1, "{"):
                _destructure(f, i + 1, n)
            elif _id(tokens, i + 1) and _p(tokens, i + 2, ":"):
                eq = _skip_sig(tokens, i + 2, n, "=")
                if eq > 0:
                    f.binds.setdefault(tokens[i + 1].value, _expr(tokens, eq + 1, n))
            continue
        if v == "function" and _id(tokens, i + 1):
            fn = _func_at(tokens, i, n)
            if fn is not None and fn.name:
                f.binds.setdefault(fn.name, _Bind("func", i, t.line, func=fn))
            continue
        if v == "import":
            _import(f, i, n)
            continue
        if v == "export":
            _export(f, i, n)
            continue
        if v == "module" and _p(tokens, i + 1, ".") and _id(tokens, i + 2, "exports"):
            if _p(tokens, i + 3, "="):
                f.default = _expr(tokens, i + 4, n)
            elif _p(tokens, i + 3, ".") and _id(tokens, i + 4) and _p(tokens, i + 5, "="):
                f.named.setdefault(tokens[i + 4].value, _expr(tokens, i + 6, n))
            continue
        if (
            v == "exports"
            and _p(tokens, i + 1, ".")
            and _id(tokens, i + 2)
            and _p(tokens, i + 3, "=")
        ):
            f.named.setdefault(tokens[i + 2].value, _expr(tokens, i + 4, n))
            continue
        if (
            v == "require"
            and _p(tokens, i + 1, "(")
            and i + 3 < n
            and tokens[i + 2].kind == "str"
            and _p(tokens, i + 3, ")")
        ):
            f.imports.append((tokens[i + 2].value, tokens[i + 2].line))
        if _p(tokens, i + 1, "="):
            f.binds.setdefault(v, _expr(tokens, i + 2, n))
        elif _p(tokens, i + 1, ".") and _id(tokens, i + 2) and _p(tokens, i + 3, "("):
            f.member_calls.append((i, v, tokens[i + 2].value, i + 3, funcs[-1] if funcs else -1))
        elif _p(tokens, i + 1, "("):
            f.plain_calls.append((i, v, i + 1))
    return f


# --- handler bodies -------------------------------------------------------------------------


@dataclass
class _Body:
    reads_body: bool = False
    reads_files: bool = False
    reads_query: bool = False
    reads_password: bool = False
    session_write: bool = False
    session_rotated: bool = False
    jwt_verify: bool = False
    user_check: bool = False
    sends_401: bool = False
    reads_auth: bool = False
    reads_cookies: bool = False
    reads_session: bool = False
    reads_jwt: bool = False
    webhook: bool = False
    login_call: bool = False
    write_call: bool = False
    limiter_wrapper: bool = False
    # where the body answers 401/403 (or, when it never does, redirects; at most
    # _REJECT_MAX + 1), the names of the request parameter, the locals whose value depends on a
    # request path (name -> absolute for an exact copy, None: opaque), the member names assigned
    # such a value (`req.needsAuth = req.path…`), and whether tracking them ran out of bounds
    rejections: tuple[int, ...] = ()
    req_names: frozenset[str] = frozenset()
    aliases: dict[str, bool | None] = field(default_factory=dict)
    member_aliases: set[str] = field(default_factory=set)
    path_overflow: bool = False

    @property
    def guard(self) -> bool:
        """Sends 401/403 and reads ``authorization`` / ``cookies`` / ``session`` / ``jwt``."""
        reads = self.reads_auth or self.reads_cookies or self.reads_session or self.reads_jwt
        return self.sends_401 and reads


def _dotted_back(tokens: Sequence[Token], j: int, lo: int) -> str:
    parts = [tokens[j].value]
    k = j - 1
    while k - 1 >= lo and _p(tokens, k, ".") and _id(tokens, k - 1) and len(parts) < _MAX_DOTTED:
        parts.insert(0, tokens[k - 1].value)
        k -= 2
    return ".".join(parts)


def _status_401(tokens: Sequence[Token], j: int) -> bool:
    return j < len(tokens) and tokens[j].kind == "num" and tokens[j].value in ("401", "403")


def _scan_body(tokens: Sequence[Token], fn: _Func, bs: int, be: int) -> _Body:
    req_names = {"req"}
    if fn.params and fn.params[0]:
        req_names.add(fn.params[0])
    out = _Body()
    first_401: int | None = None
    first_user: int | None = None
    webhook_class = False
    rejections: list[int] = []
    redirects: list[int] = []
    copies = _PathCopies(tokens, bs, be, req_names, out)
    for j in range(bs, be):
        copies.step(j)
        t = tokens[j]
        kind = t.kind
        if kind == "str":
            low = t.value.lower()
            if low == "authorization":
                out.reads_auth = True
            if "x-hub-signature" in low or "stripe-signature" in low or "svix" in low:
                out.webhook = True
            continue
        if kind == "punct":
            if t.value == "{":
                close = match_close(tokens, j)
                if (
                    close > 0
                    and _p(tokens, close + 1, "=")
                    and close + 4 < len(tokens)
                    and tokens[close + 2].value in req_names
                    and _p(tokens, close + 3, ".")
                    and _id(tokens, close + 4, "body")
                ):
                    out.reads_body = True
                    for s, _e in split_call(tokens, j):
                        if tokens[s].kind == "id" and tokens[s].value in PASSWORD_FIELDS:
                            out.reads_password = True
                elif (
                    close > 0
                    and _p(tokens, close + 1, "=")
                    and close + 2 < be
                    and tokens[close + 2].kind == "id"
                    and tokens[close + 2].value in req_names
                    and not _p(tokens, close + 3, ".")
                ):
                    _destructured_aliases(tokens, j, out)
            continue
        if kind != "id":
            continue
        v = t.value
        prev_dot = j > bs and tokens[j - 1].kind == "punct" and tokens[j - 1].value in (".", "?.")
        if v in req_names and not prev_dot and _p(tokens, j + 1, ".") and _id(tokens, j + 2):
            m = tokens[j + 2].value
            if m == "body":
                out.reads_body = True
                if _p(tokens, j + 3, ".") and _id(tokens, j + 4):
                    out.reads_password |= tokens[j + 4].value in PASSWORD_FIELDS
                elif _p(tokens, j + 3, "[") and j + 4 < len(tokens):
                    out.reads_password |= string_value(tokens[j + 4]) in PASSWORD_FIELDS
            elif m in ("files", "file"):
                out.reads_files = True
            elif m == "query":
                out.reads_query = True
            elif m in ("user", "isAuthenticated"):
                if not _p(tokens, j + 3, "=") and first_user is None:
                    first_user = j
            elif m in ("cookies", "signedCookies"):
                out.reads_cookies = True
            elif m == "session":
                out.reads_session = True
                if _p(tokens, j + 3, ".") and _id(tokens, j + 4):
                    sm = tokens[j + 4].value
                    if sm == "regenerate":
                        out.session_rotated = True
                    elif _p(tokens, j + 5, "="):
                        out.session_write = True
                    elif sm == "user" and first_user is None:
                        first_user = j
                elif _p(tokens, j + 3, "["):
                    close = match_close(tokens, j + 3)
                    if close > 0 and _p(tokens, close + 1, "="):
                        out.session_write = True
        elif v in ("authorization", "Authorization"):
            out.reads_auth = True
        elif v in ("cookies", "signedCookies"):
            out.reads_cookies = True
        elif v == "session":
            out.reads_session = True
        elif v == "jwt":
            out.reads_jwt = True
            if _p(tokens, j + 1, ".") and _p(tokens, j + 3, "("):
                member = tokens[j + 2].value
                if member in ("verify", "decode"):
                    out.webhook = True
                if member == "verify":
                    out.jwt_verify = True
        elif v in SIGNATURE_IDS:
            out.webhook = True
        elif v == "Webhook":
            webhook_class = True
        elif v == "verify" and webhook_class:
            out.webhook = True
        elif v == "consume" and prev_dot and _p(tokens, j + 1, "("):
            out.limiter_wrapper = True
        elif v in ("status", "sendStatus", "createError") and _p(tokens, j + 1, "("):
            if _status_401(tokens, j + 2):
                first_401 = j if first_401 is None else first_401
                if len(rejections) <= _REJECT_MAX:
                    rejections.append(j)
        elif v == "statusCode" and _p(tokens, j + 1, "=") and _status_401(tokens, j + 2):
            first_401 = j if first_401 is None else first_401
            if len(rejections) <= _REJECT_MAX:
                rejections.append(j)
        elif v == "redirect" and prev_dot and _p(tokens, j + 1, "("):
            if len(redirects) <= _REJECT_MAX:
                redirects.append(j)
        if _p(tokens, j + 1, "("):
            callee = _dotted_back(tokens, j, bs)
            if is_login_call(callee):
                strategy = string_value(tokens[j + 2]) if j + 2 < be else None
                if not (v == "authenticate" and strategy is not None and strategy != "local"):
                    out.login_call = True
            if v in WRITE_CALLS:
                out.write_call = True
    out.sends_401 = first_401 is not None
    out.user_check = first_user is not None and first_401 is not None and first_user < first_401
    # a redirect is a rejection only in a guard that never answers 401/403 (`requireAuth` ->
    # `/login`); next to one it is a host / scheme redirect, not the sign-in check
    out.rejections = tuple(rejections or redirects)
    out.req_names = frozenset(req_names)
    return out


def _path_read(
    tokens: Sequence[Token],
    k: int,
    lo: int,
    req_names: Set[str],
    aliases: dict[str, bool | None],
    members: Set[str],
) -> tuple[int, bool | None] | None:
    """(start, absolute) when token ``k`` reads the request path: ``req.path`` / ``req.url``
    (relative) or ``req.originalUrl`` (absolute) ending at ``k``, an exact copy of one; or
    (start, None) for a read we do not model (a derived copy, ``….pathname``, ``….baseUrl``, a
    member assigned a path-derived value)."""
    t = tokens[k]
    if t.kind != "id":
        return None
    v = t.value
    if not (k > lo and tokens[k - 1].kind == "punct" and tokens[k - 1].value in (".", "?.")):
        if v in aliases:
            return k, aliases[v]
        return (k, None) if v == "pathname" else None
    start = k - 2 if k - 2 >= lo else k
    recv = tokens[start]
    on_req = start < k and recv.kind == "id" and recv.value in req_names
    if v in _PATH_PROPS and on_req:
        return start, _PATH_PROPS[v]
    if v == "originalUrl" or v in _PATH_OPAQUE or v in members:
        return start, None
    return None


class _PathCopies:
    """Follows, token by token, the locals (and member names) whose value depends on the request
    path: the target of an assignment in a statement that reads the path before or after its
    ``=`` (``const needsAuth = PROTECTED.some((p) => req.path.startsWith(p))``, across lines and
    arrow bodies), or inside a block entered under such a statement (``if (req.path…) { needs =
    true }``). An exact copy (``const p = req.path``) keeps its absoluteness; the rest are
    opaque, so a rejection whose condition reads them is unknown. Past ``_ALIASES_MAX`` names,
    ``_COPY_DEPTH_MAX`` nested blocks or a ``_PATTERN_MAX``-token pattern it stops and marks the
    body ``path_overflow`` (every scope unknown). Linear: each token is stepped once and each
    pending assignment is resolved once."""

    def __init__(
        self, tokens: Sequence[Token], bs: int, be: int, req_names: Set[str], out: _Body
    ) -> None:
        self.tokens = tokens
        self.bs = bs
        self.be = be
        self.req_names = req_names
        self.out = out
        self.live = True
        self.taint = False  # the current statement reads the path (or sits under one that does)
        # one per open block: [inherited taint, taint of the statement it opened in, a read
        # inside, a statement block (`if (…) {`, `else {`) rather than an expression one]
        self.levels: list[list[bool]] = [[False, False, False, True]]
        # assignments of the current statements: (level, `=` index, exact copy possible, names)
        self.pending: list[tuple[int, int, bool, tuple[tuple[bool, str], ...]]] = []
        self.patterns: dict[int, tuple[tuple[bool, str], ...] | None] = {}  # `]` / `}` -> names

    def _fail(self) -> None:
        self.out.path_overflow = True
        self.live = False

    def _add(self, member: bool, name: str, absolute: bool | None) -> None:
        out = self.out
        if member:
            if name not in out.member_aliases:
                if len(out.member_aliases) >= _ALIASES_MAX:
                    self._fail()
                    return
                out.member_aliases.add(name)
            return
        if name in out.aliases:
            if out.aliases[name] != absolute:
                out.aliases[name] = None  # copied twice, differently: opaque
            return
        if len(out.aliases) >= _ALIASES_MAX:
            self._fail()
            return
        out.aliases[name] = absolute

    def _breaks(self, j: int) -> bool:
        """A line break before token ``j`` ends the statement (automatic semicolon insertion)."""
        tokens = self.tokens
        return (
            j > self.bs
            and _asi_break(tokens, j - 1, j)
            and tokens[j].value not in _NO_START_IDS
            and tokens[j - 1].value not in _NO_END_IDS
        )

    def _terminal(self, e: int) -> bool:
        """The expression that ends before token ``e`` is the whole right-hand side."""
        if e >= self.be:
            return True
        t = self.tokens[e]
        return (t.kind == "punct" and t.value in (";", ",", ")", "]", "}")) or self._breaks(e)

    def _end_statement(self) -> None:
        level = len(self.levels) - 1
        while self.pending and self.pending[-1][0] >= level:
            self.pending.pop()
        self.taint = self.levels[-1][0]

    def _pattern(self, o: int, close: int) -> tuple[tuple[bool, str], ...] | None:
        """The names an assignment to the pattern ``[o, close]`` writes (None: too big)."""
        tokens = self.tokens
        if tokens[o].value == "[" and o > self.bs:
            base = tokens[o - 1]
            if base.kind == "id" and base.value not in _DECL_KEYWORDS:  # `flags[i] = …`
                member = o - 2 >= self.bs and tokens[o - 2].value in (".", "?.")
                return ((member, base.value),)
            if base.kind == "punct" and base.value in (")", "]"):
                return ()
        if close - o > _PATTERN_MAX:
            return None
        return tuple(
            (False, tokens[k].value) for k in range(o + 1, close) if tokens[k].kind == "id"
        )

    def _declared(self, k: int) -> str | None:
        """``const <name>: <type> =`` ending at token ``k``: the declared name."""
        tokens = self.tokens
        i = k
        while i > self.bs + 1 and k - i < _TYPE_BACK:
            t = tokens[i]
            if t.kind == "punct" and t.value in (";", "{", "}", "=", "=>"):
                return None
            if t.kind == "punct" and t.value == ":" and _id(tokens, i - 1):
                before = tokens[i - 2]
                if before.value in _DECL_KEYWORDS or before.value == ",":
                    return tokens[i - 1].value
            i -= 1
        return None

    def _assign(self, j: int) -> None:
        tokens = self.tokens
        k = j - 1
        if k < self.bs:
            return
        exactable = True
        if tokens[k].kind == "punct" and tokens[k].value in _ASSIGN_COMPOUND:
            exactable, k = False, k - 1
            if k < self.bs:
                return
        t = tokens[k]
        if t.kind == "id":
            member = k > self.bs and tokens[k - 1].value in (".", "?.")
            names: tuple[tuple[bool, str], ...] = ((member, t.value),)
            exactable = exactable and not member
            declared = None if member else self._declared(k - 1)
            if declared is not None:  # `const p: string = req.path`
                names = ((False, declared), (False, t.value))
                exactable = False
        elif t.kind == "punct" and t.value in ("]", "}") and k in self.patterns:
            found = self.patterns[k]
            if found is None:
                self._fail()
                return
            names, exactable = found, False
        else:
            return  # `a <= b`, `(a) = b`, …
        if self.taint:
            for member, name in names:
                self._add(member, name, None)
            return
        self.pending.append((len(self.levels) - 1, j, exactable, names))

    def _read(self, start: int, end: int, absolute: bool | None) -> None:
        self.taint = True
        self.levels[-1][2] = True
        for _level, eq, exactable, names in self.pending:
            exact = exactable and absolute is not None and start == eq + 1 and self._terminal(end)
            for member, name in names:
                self._add(member, name, absolute if exact else None)
        self.pending.clear()

    def _open(self, j: int) -> None:
        """A ``{``: a statement block inherits the taint of the statement it opens in."""
        tokens = self.tokens
        if len(self.levels) > _COPY_DEPTH_MAX:
            self._fail()
            return
        prev = tokens[j - 1] if j > self.bs else None
        stmt = prev is None or prev.value in (";", "{", "}", "else", "try", "finally", "do")
        if prev is not None and prev.value == ")":
            o = _opener_of(tokens, j - 1, self.bs)
            stmt = o > self.bs and _id(tokens, o - 1) and tokens[o - 1].value in _BLOCK_KEYWORDS
        self.levels.append([self.taint, self.taint, False, stmt])

    def _close(self, j: int) -> None:
        if len(self.levels) <= 1:
            return
        level = len(self.levels) - 1
        while self.pending and self.pending[-1][0] >= level:
            self.pending.pop()
        _inherited, saved, inside, stmt = self.levels.pop()
        if inside:
            self.levels[-1][2] = True
        nxt = self.tokens[j + 1].value if j + 1 < self.be else ""
        if stmt and nxt not in ("else", "catch", "finally"):
            self._end_statement()
        else:
            self.taint = saved or inside

    def step(self, j: int) -> None:
        """Reads token ``j``; called for every token of the body, in order."""
        if not self.live:
            return
        tokens = self.tokens
        t = tokens[j]
        if self._breaks(j):
            self._end_statement()
        if t.kind == "punct":
            v = t.value
            if v == ";":
                self._end_statement()
            elif v == "=":
                self._assign(j)
            elif v == "}":
                self._close(j)
            elif v in ("{", "["):
                close = match_close(tokens, j)
                if close > j and _p(tokens, close + 1, "="):
                    self.patterns[close] = self._pattern(j, close)
                if v == "{":
                    self._open(j)
            return
        hit = _path_read(
            tokens, j, self.bs, self.req_names, self.out.aliases, self.out.member_aliases
        )
        if hit is not None:
            self._read(hit[0], j + 1, hit[1])


def _opener_of(tokens: Sequence[Token], close: int, lo: int) -> int:
    """The opener of the bracket closing at ``close`` (-1 when not found within the body)."""
    depth = 0
    k = close
    steps = 0
    while k >= lo and steps < _PATTERN_MAX * 4:
        v = tokens[k].value if tokens[k].kind == "punct" else ""
        if v in (")", "]", "}"):
            depth += 1
        elif v in ("(", "[", "{"):
            depth -= 1
            if depth == 0:
                return k if match_close(tokens, k) == close else -1
        k -= 1
        steps += 1
    return -1


def _destructured_aliases(tokens: Sequence[Token], open_: int, out: _Body) -> None:
    """``const { path, originalUrl: url } = req`` at the ``{`` index ``open_``."""
    aliases = out.aliases
    for s, e in split_call(tokens, open_):
        if len(aliases) >= _ALIASES_MAX:
            out.path_overflow = True
            return
        t = tokens[s]
        if t.kind != "id" or (t.value not in _PATH_PROPS and t.value not in _PATH_OPAQUE):
            continue
        if e - s == 1:
            aliases[t.value] = _PATH_PROPS.get(t.value)
        elif e - s == 3 and _p(tokens, s + 1, ":") and _id(tokens, s + 2):
            aliases[tokens[s + 2].value] = _PATH_PROPS.get(t.value)


def _always_accepts(tokens: Sequence[Token], fn: _Func) -> bool:
    """A CORS ``origin`` callback with no condition that calls back ``(null, true)`` or
    ``(null, <origin>)``."""
    bs, be = _body_range(tokens, fn)
    if be - bs > _ACCEPT_BODY_MAX:
        return False
    origin = fn.params[0] if fn.params else None
    accepted = False
    for j in range(bs, be):
        t = tokens[j]
        if t.kind in ("id", "punct") and t.value in _ALWAYS_ACCEPT_BLOCKERS:
            return False
        if t.kind == "id" and t.value == "null" and _p(tokens, j + 1, ","):
            if j + 2 < be and tokens[j + 2].kind == "id":
                nxt = tokens[j + 2].value
                accepted |= nxt == "true" or (origin is not None and nxt == origin)
    return accepted


# --- path-conditional guard scopes ----------------------------------------------------------


@dataclass(frozen=True)
class _Scope:
    """The request paths one rejection of a guard runs for: every path starting with each of
    ``require`` and matching none of ``exclude`` (``unknown``: an unreadable scope). Each
    literal carries whether it is absolute (``req.originalUrl``) or relative to the ``use``
    path (``req.path``, ``req.url``)."""

    unknown: bool = False
    require: tuple[tuple[str, bool], ...] = ()
    exclude: tuple[tuple[str, str, bool], ...] = ()  # ("eq" | "pre", literal, absolute)


_UNKNOWN_SCOPE = _Scope(unknown=True)
_FREE = "free"  # a condition term that does not read the request path
_OPAQUE = "opaque"  # a term that reads it in a way we do not model


@dataclass
class _Acc:
    unknown: bool = False
    require: list[tuple[str, bool]] = field(default_factory=list)
    exclude: list[tuple[str, str, bool]] = field(default_factory=list)


class _PathScopes:
    """Walks back from each rejection of one function body to its start, reading the
    conditions it sits under (``if (<path>…) { … }``, ``else`` of one, ``switch (<path>)``) and
    the earlier exits on the path (``if (req.path === '/login') return next();``), never past
    ``_SCOPE_WALK_MAX`` steps a walk or ``budget`` steps in all."""

    def __init__(
        self, tokens: Sequence[Token], body: _Body, floor: int, ceiling: int, budget: int
    ) -> None:
        self.tokens = tokens
        self.body = body
        self.floor = floor
        self.ceiling = ceiling
        self.budget = budget
        self.openers: dict[int, int] = {}

    # -- token helpers -----------------------------------------------------------------------

    def _charge(self, steps: int) -> bool:
        self.budget -= steps
        return self.budget >= 0

    def _opener(self, close: int) -> int:
        return self.openers.get(close, -1)

    def _path_at(self, k: int) -> bool:
        """Token ``k`` reads the request path (``req.path``, an alias, ``….originalUrl``)."""
        body = self.body
        hit = _path_read(
            self.tokens, k, self.floor, body.req_names, body.aliases, body.member_aliases
        )
        return hit is not None

    def _mentions(self, a: int, b: int) -> bool | None:
        """Whether ``[a, b)`` reads the request path (None: out of budget)."""
        if not self._charge(max(b - a, 0)):
            return None
        return any(self._path_at(k) for k in range(a, b))

    def _ref(self, s: int) -> tuple[int, bool] | None:
        """(end, absolute) of a plain path read starting at ``s``: an alias or ``req.<prop>``."""
        tokens = self.tokens
        if s >= self.ceiling or tokens[s].kind != "id":
            return None
        v = tokens[s].value
        if v in self.body.aliases and not (s > self.floor and _p(tokens, s - 1, ".")):
            absolute = self.body.aliases[v]
            return (s + 1, absolute) if absolute is not None else None
        if v in self.body.req_names and (_p(tokens, s + 1, ".") or _p(tokens, s + 1, "?.")):
            if _id(tokens, s + 2) and tokens[s + 2].value in _PATH_PROPS:
                return s + 3, _PATH_PROPS[tokens[s + 2].value]
        return None

    def _term(self, s: int, e: int) -> object:
        """One ``&&`` / ``||`` operand: ``_FREE``, ``_OPAQUE`` or ``(kind, positive, literals,
        absolute)`` for ``<path>.startsWith('<lit>')`` (kind ``pre``), ``<path> === '<lit>'``
        and ``['<lit>', …].includes(<path>)`` (kind ``eq``), each possibly negated."""
        tokens = self.tokens
        neg = False
        for _ in range(8):
            if s < e and _p(tokens, s, "!"):
                neg, s = not neg, s + 1
            elif s < e and _p(tokens, s, "(") and match_close(tokens, s) == e - 1:
                s, e = s + 1, e - 1
            else:
                break
        mentions = self._mentions(s, e)
        if mentions is None:
            return _OPAQUE
        if not mentions:
            return _FREE
        ref = self._ref(s)
        if ref is not None:
            r, absolute = ref
            if (
                r + 5 == e
                and _p(tokens, r, ".")
                and _id(tokens, r + 1, "startsWith")
                and _p(tokens, r + 2, "(")
                and _p(tokens, r + 4, ")")
            ):
                lit = string_value(tokens[r + 3])
                if lit is not None:
                    return ("pre", not neg, (lit,), absolute)
            if r + 2 == e and tokens[r].kind == "punct" and tokens[r].value in _EQ_OPS:
                lit = string_value(tokens[r + 1])
                if lit is not None:
                    return ("eq", (tokens[r].value in ("===", "==")) != neg, (lit,), absolute)
        if s + 2 < e and tokens[s + 1].kind == "punct" and tokens[s + 1].value in _EQ_OPS:
            lit = string_value(tokens[s])
            ref = self._ref(s + 2)
            if lit is not None and ref is not None and ref[0] == e:
                return ("eq", (tokens[s + 1].value in ("===", "==")) != neg, (lit,), ref[1])
        if _p(tokens, s, "["):
            c = match_close(tokens, s)
            if (
                c > s
                and _p(tokens, c + 1, ".")
                and _id(tokens, c + 2, "includes")
                and _p(tokens, c + 3, "(")
                and match_close(tokens, c + 3) == e - 1
            ):
                ref = self._ref(c + 4)
                items = split_call(tokens, s)
                if ref is not None and ref[0] == e - 1 and len(items) <= _INCLUDES_MAX:
                    lits = [string_value(tokens[a]) if b - a == 1 else None for a, b in items]
                    if lits and all(lit is not None for lit in lits):
                        return ("eq", not neg, tuple(lits), ref[1])
        return _OPAQUE

    def _split(self, a: int, b: int) -> tuple[str, list[tuple[int, int]]] | None:
        """(``and`` | ``or`` | ``one``, operands) of a condition, or None when it mixes ``&&``
        and ``||`` or has a ``?``, ``??``, ``,`` or assignment at its top level."""
        tokens = self.tokens
        ops: set[str] = set()
        terms: list[tuple[int, int]] = []
        start = k = a
        while k < b:
            t = tokens[k]
            if t.kind == "punct":
                v = t.value
                if v in ("(", "[", "{"):
                    c = match_close(tokens, k)
                    if c < 0 or c >= b:
                        return None
                    k = c + 1
                    continue
                if v in ("&&", "||"):
                    ops.add(v)
                    terms.append((start, k))
                    start = k + 1
                elif v in ("?", "??", ",", "="):
                    return None
            k += 1
        terms.append((start, b))
        if len(ops) > 1:
            return None
        return ("and" if "&&" in ops else "or" if ops else "one"), terms

    def _own(self, a: int, b: int, acc: _Acc) -> None:
        """The rejection runs only when the condition ``[a, b)`` holds."""
        mentions = self._mentions(a, b)
        if not mentions:
            acc.unknown |= mentions is None
            return
        split = self._split(a, b)
        if split is None or split[0] == "or":
            acc.unknown = True
            return
        for s, e in split[1]:
            term = self._term(s, e)
            if term is _FREE:
                continue
            if term is _OPAQUE:
                acc.unknown = True
                return
            kind, positive, lits, absolute = term  # type: ignore[misc]
            if positive and kind == "pre":
                acc.require.append((lits[0], absolute))
            elif not positive:
                acc.exclude.extend((kind, lit, absolute) for lit in lits)
            else:
                acc.unknown = True
                return

    def _exempt(self, a: int, b: int, acc: _Acc) -> None:
        """The rejection runs only when the condition ``[a, b)`` does not hold (an earlier exit
        on it, or the ``if`` of the ``else`` the rejection sits in)."""
        mentions = self._mentions(a, b)
        if not mentions:
            acc.unknown |= mentions is None
            return
        split = self._split(a, b)
        if split is None or split[0] == "and":
            acc.unknown = True
            return
        for s, e in split[1]:
            term = self._term(s, e)
            if term is _FREE:
                continue
            if term is _OPAQUE:
                acc.unknown = True
                return
            kind, positive, lits, absolute = term  # type: ignore[misc]
            if positive:
                acc.exclude.extend((kind, lit, absolute) for lit in lits)
            elif kind == "pre":
                acc.require.append((lits[0], absolute))
            else:
                acc.unknown = True
                return

    def _is_if_close(self, k: int) -> bool:
        if not _p(self.tokens, k, ")"):
            return False
        o = self._opener(k)
        return o >= 1 and _id(self.tokens, o - 1, "if")

    def _chains(self, k: int) -> bool:
        """The statement that starts after token ``k`` continues one that started before it
        (``else if``, ``if (a) if (b)``, ``for (…) if (…)``)."""
        if k < self.floor:
            return False
        if _id(self.tokens, k, "else"):
            return True
        if not _p(self.tokens, k, ")"):
            return False
        o = self._opener(k)
        return o >= 1 and _id(self.tokens, o - 1) and self.tokens[o - 1].value in _BLOCK_KEYWORDS

    def _consequent(self, close: int) -> tuple[int, int]:
        """Token range of the consequent of the ``if`` whose condition closes at ``close``."""
        tokens = self.tokens
        s = close + 1
        if _p(tokens, s, "{"):
            e = match_close(tokens, s)
            return (s + 1, e) if e > s else (s, self.ceiling)
        e = _expr_end(tokens, s, self.ceiling, _SCOPE_WALK_MAX)
        self._charge(min(e - s, _SCOPE_WALK_MAX))
        return s, e

    def _if_of_else(self, e: int) -> tuple[int, int] | None:
        """(condition opener, condition close) of the ``if`` whose ``else`` is token ``e``."""
        tokens = self.tokens
        k = e - 1
        if _p(tokens, k, "}"):
            o = self._opener(k)
            return (self._opener(o - 1), o - 1) if o >= 1 and self._is_if_close(o - 1) else None
        if _p(tokens, k, ";"):
            k -= 1
        steps = 0
        while k >= self.floor and steps < _ELSE_WALK_MAX:
            steps += 1
            t = tokens[k]
            if t.kind == "punct":
                if t.value in (")", "]", "}"):
                    o = self._opener(k)
                    if o < 0 or t.value == "}":
                        return None
                    if self._is_if_close(k):
                        return o, k
                    k = o - 1
                    continue
                if t.value in (";", "{"):
                    return None
            k -= 1
        return None

    def _else(self, e: int, acc: _Acc, *, own: bool) -> int:
        """Reads the ``if`` of the ``else`` at ``e``; returns where the walk goes on."""
        found = self._if_of_else(e)
        if found is None:
            acc.unknown = True
            return e - 1
        o, c = found
        if own:
            self._exempt(o + 1, c, acc)
        elif self._mentions(o + 1, c) is not False:
            acc.unknown = True  # a branch on the path before the rejection: not modelled
        return o - 2

    def _sibling(self, o: int, c: int, rng: tuple[int, int], acc: _Acc) -> None:
        """An earlier ``if`` on the path: an exit (``return next()``) exempts its paths."""
        rej = self.body.rejections
        at = bisect_left(rej, rng[0])
        if at < len(rej) and rej[at] < rng[1]:
            return  # it rejects too: it exempts nothing
        mentions = self._mentions(o + 1, c)
        if not mentions:
            acc.unknown |= mentions is None
            return
        if not self._charge(rng[1] - rng[0]):
            acc.unknown = True
            return
        tokens = self.tokens
        if any(
            tokens[k].kind == "id" and tokens[k].value in ("return", "throw")
            for k in range(rng[0], rng[1])
        ):
            self._exempt(o + 1, c, acc)
        else:
            acc.unknown = True  # a branch on the path that does not exit (sets a flag): unread

    # -- the walk ----------------------------------------------------------------------------

    def _walk(self, r: int) -> _Scope:
        tokens = self.tokens
        acc = _Acc()
        own = True  # still inside the statement the rejection belongs to
        after = r
        j = r - 1
        steps = 0
        while j >= self.floor and not acc.unknown:
            steps += 1
            if steps > _SCOPE_WALK_MAX or not self._charge(1):
                acc.unknown = True
                break
            t = tokens[j]
            if own and _asi_break(tokens, j, after) and not self._chains(j):
                own = False
            after = j
            if t.kind == "punct":
                v = t.value
                if v == ";":
                    own = False
                elif v in (")", "]", "}"):
                    o = self._opener(j)
                    if o < 0:
                        j -= 1
                        continue
                    if self._is_if_close(j):
                        rng = self._consequent(j)
                        mine = own or rng[0] <= r < rng[1]
                        if mine:
                            self._own(o + 1, j, acc)
                        else:
                            self._sibling(o, j, rng, acc)
                        j = o - 2  # past `if`
                        own = mine and self._chains(j)
                        after = o - 1
                        continue
                    if v == ")" and _id(tokens, o - 1) and tokens[o - 1].value in _LOOP_KEYWORDS:
                        if self._mentions(o + 1, j) is not False:
                            acc.unknown = True  # `switch (req.path)`, a loop over the path
                    elif own and self._mentions(o, j) is not False:
                        acc.unknown = True  # `(req.path === '/a' && …) ? reject : next()`
                    if v == "}":
                        own = False
                    j = o - 1
                    continue
                elif v == "{":
                    k = j - 1
                    if self._is_if_close(k):
                        o = self._opener(k)
                        self._own(o + 1, k, acc)
                        j = o - 2
                        own = self._chains(j)
                        after = o - 1
                        continue
                    if _p(tokens, k, ")"):
                        o = self._opener(k)
                        if o >= 1 and _id(tokens, o - 1) and tokens[o - 1].value in _LOOP_KEYWORDS:
                            if self._mentions(o + 1, k) is not False:
                                acc.unknown = True
                    if _id(tokens, k, "else"):
                        j = self._else(k, acc, own=True)
                        own = self._chains(j)
                        after = j + 1
                        continue
                elif (
                    v in ("(", "[")
                    and _id(tokens, j - 1)
                    and tokens[j - 1].value
                    in (
                        "if",
                        *_LOOP_KEYWORDS,
                    )
                ):
                    c = match_close(tokens, j)
                    if self._mentions(j + 1, c if c > j else self.ceiling) is not False:
                        acc.unknown = True  # the rejection sits inside the condition itself
            elif t.kind == "id":
                if t.value == "else":
                    j = self._else(j, acc, own=own)
                    own = own and self._chains(j)
                    after = j + 1
                    continue
                if own and self._path_at(j):
                    acc.unknown = True  # read in the rejection's own expression
            j -= 1
        if acc.unknown:
            return _UNKNOWN_SCOPE
        return _Scope(False, tuple(acc.require), tuple(acc.exclude))

    def scopes(self) -> tuple[_Scope, ...]:
        """The scope of each rejection; ``()`` when one of them runs for every path."""
        if self.body.path_overflow or not self._charge(self.ceiling - self.floor):
            return (_UNKNOWN_SCOPE,)
        tokens = self.tokens
        for k in range(self.floor, self.ceiling):
            t = tokens[k]
            if t.kind == "punct" and t.value in ("(", "[", "{"):
                c = match_close(tokens, k)
                if c >= 0:
                    self.openers[c] = k
        out: list[_Scope] = []
        for r in self.body.rejections[:_REJECT_MAX]:
            scope = self._walk(r)
            if scope == _Scope():
                return ()
            if scope not in out:
                out.append(scope)
        if len(self.body.rejections) > _REJECT_MAX and _UNKNOWN_SCOPE not in out:
            out.append(_UNKNOWN_SCOPE)
        return tuple(out)


def _asi_break(tokens: Sequence[Token], j: int, after: int) -> bool:
    """A line break between ``tokens[j]`` and ``tokens[after]`` that ends a statement."""
    if after >= len(tokens) or tokens[after].line <= tokens[j].line:
        return False
    if tokens[after].kind not in ("id", "num", "str", "tpl"):
        return False
    prev = tokens[j]
    return prev.kind in ("id", "num", "str", "tpl", "regex") or prev.value in (")", "]", "}")


def _route_head(path: str) -> tuple[str, bool]:
    """The literal head of a route path and whether a parameter or wildcard follows it."""
    for i, ch in enumerate(path):
        if ch in _ROUTE_SPECIAL:
            return path[:i], True
    return path, False


def _match(kind: str, path: str, lit: str) -> bool | None:
    """Whether every request that reaches route ``path`` has a path equal to (``eq``) or
    starting with (``pre``) ``lit`` (True), none does (False), or some do (None)."""
    head, special = _route_head(path)
    if kind == "pre":
        if head.startswith(lit):
            return True
        return None if special and lit.startswith(head) else False
    if not special:
        if path == lit:
            return True
        return None if path.rstrip("/") == lit.rstrip("/") else False  # non-strict routing
    return None if lit.startswith(head) else False


def _relative(full: str, base: str | None) -> str | None:
    """``full`` relative to the ``use`` path ``base`` (what ``req.path`` reads there)."""
    if base is None or base.startswith(UNKNOWN_PREFIX):
        return None
    b = base.rstrip("/")
    if not b:
        return full
    if full == b:
        return "/"
    return full[len(b) :] if full.startswith(b + "/") else None


def _scope_covers(scope: _Scope, base: str | None, full: str, pattern: bool) -> bool | None:
    if scope.unknown or pattern or full.startswith(UNKNOWN_PREFIX):
        return None
    rel = _relative(full, base)
    verdict: bool | None = True
    for lit, absolute in scope.require:
        target = full if absolute else rel
        got = _match("pre", target, lit) if target is not None else None
        if got is False:
            return False
        if got is None:
            verdict = None
    for kind, lit, absolute in scope.exclude:
        target = full if absolute else rel
        got = _match(kind, target, lit) if target is not None else None
        if got:
            return False
        if got is None:
            verdict = None
    return verdict


def _covers(scopes: tuple[_Scope, ...], base: str | None, full: str, pattern: bool) -> bool | None:
    """Whether a guard with these rejection scopes runs for route ``full`` (None: cannot tell);
    a guard runs when any of its rejections does."""
    if not scopes:
        return True
    verdict: bool | None = False
    for scope in scopes:
        got = _scope_covers(scope, base, full, pattern)
        if got:
            return True
        if got is None:
            verdict = None
    return verdict


# --- resolution -----------------------------------------------------------------------------


@dataclass(frozen=True)
class _Val:
    kind: str  # app | router | func | call | object | exports | ext | unbound | unresolved | other
    file: str = ""
    name: str = ""
    bind: _Bind | None = field(default=None, compare=False)
    spec: str = ""
    members: tuple[str, ...] = ()


UNRESOLVED = _Val("unresolved")
OTHER = _Val("other")


@dataclass(frozen=True)
class _Effect:
    kind: str  # mount | unknown | auth | limit | csrf | body | login_local
    file: str = ""
    line: int = 0
    marker: str = ""
    strength: str = "heuristic"
    ref: tuple[str, str] | None = None
    body: str = ""
    limit: str | None = None
    bearer: bool = False
    # a guard's rejection scopes (``()``: it runs for every path it is mounted on)
    scopes: tuple[_Scope, ...] = ()

    def evidence(self, scope: str) -> Evidence:
        return Evidence(self.marker, scope, self.strength, self.file, self.line)


_NON_GUARD = _Effect("non_guard")


@dataclass
class _UseEv:
    file: str
    order: int
    paths: list[str | None]  # [""] when no path; None = a path we cannot read
    effects: list[_Effect]


@dataclass
class _RouteEv:
    file: str
    order: int
    line: int
    methods: list[str]
    paths: list[tuple[str, bool]]  # (path, is a regex)
    chain: list[_Effect]
    handler: str | None
    handler_line: int | None
    body: _Body | None


@dataclass(frozen=True)
class _Entry:
    scope: str | None  # absolute path prefix; "" = every route; None = unreadable
    effect: _Effect
    level: str  # app | router
    base: str | None = None  # the `use` path `req.path` is relative to (None: unreadable)


def _keep(entries: list[_Entry], entry: _Entry) -> None:
    """Append a ``use`` entry, keeping the list small: at most ``EVIDENCE_MAX`` unscoped entries
    of a kind (two per body parser kind, the newest), one unknown per scope, and past
    ``_MAX_ENTRIES`` only one catch-all unknown for a guard we can no longer place."""
    eff = entry.effect
    if eff.kind == "unknown" and any(
        e.effect.kind == "unknown" and e.scope == entry.scope for e in entries
    ):
        return
    if entry.scope == "" and not eff.scopes:
        same = [
            i
            for i, e in enumerate(entries)
            if e.scope == ""
            and e.level == entry.level
            and e.effect.kind == eff.kind
            and e.effect.body == eff.body
            and not e.effect.scopes
        ]
        if eff.kind == "body" and len(same) >= 2:
            del entries[same[0]]
        elif len(same) >= EVIDENCE_MAX:
            return
    if len(entries) >= _MAX_ENTRIES:
        if eff.kind in ("auth", "unknown") and not any(
            e.scope is None and e.effect.kind == "unknown" for e in entries
        ):
            entries.append(_Entry(None, _Effect("unknown", eff.file, eff.line), entry.level))
        return
    entries.append(entry)


def _applies(scope: str | None, path: str) -> bool | None:
    """Whether a ``use`` scoped to ``scope`` covers ``path`` (None: cannot tell)."""
    if scope is None:
        return None
    if scope in ("", "/"):
        return True
    if path.startswith(UNKNOWN_PREFIX) != scope.startswith(UNKNOWN_PREFIX):
        return None
    base = scope.rstrip("/")
    return path == base or path.startswith(base + "/")


class _Express:
    def __init__(self, root: AppRoot, corpus: Corpus, edge: Edge) -> None:
        self.root = root
        self.edge = edge
        self.app = App(
            id=app_id_for(FRAMEWORK, root.root),
            framework=FRAMEWORK,
            root=root.root,
            entry_file=root.entry_file,
            entry_line=root.entry_line,
        )
        self.files: dict[str, _File] = {
            rel: _scan(rel, corpus.js[rel].tokens)
            for rel in corpus.under(root.root)
            if rel in corpus.js
        }
        self._names: dict[tuple[str, str], _Val] = {}
        self._bodies: dict[tuple[str, int], _Body] = {}
        self._budget: dict[str, int] = {}
        self._scopes_of: dict[tuple[str, int], tuple[_Scope, ...]] = {}
        self._scope_budget: dict[str, int] = {}
        self._walk_budget = 0
        self.events: dict[tuple[str, str], list[_UseEv | _RouteEv]] = {}
        self.routes: list[Route] = []
        self.sites: list[Site] = []
        self.visited: set[tuple[str, str]] = set()
        self.app_guards: list[Evidence] = []
        self.app_limiters: list[Evidence] = []
        self.csrf_global = "unknown"
        self.limiter_imported = False
        self._limiter_imports: dict[str, tuple[str, int]] = {}

    # -- names, modules and exports ----------------------------------------------------------

    def _resolve_spec(self, rel: str, spec: str) -> str | None:
        if not spec.startswith(("./", "../")) and spec not in (".", ".."):
            return None
        joined = posixpath.normpath(posixpath.join(posixpath.dirname(rel), spec))
        if joined == ".." or joined.startswith("../"):
            return None
        candidates = [joined] if joined.lower().endswith(RESOLVE_EXTS) else []
        candidates += [joined + ext for ext in RESOLVE_EXTS]
        candidates += [f"{joined}/index{ext}" for ext in RESOLVE_EXTS]
        return next((c for c in candidates if c in self.files), None)

    def resolve_name(self, rel: str, name: str, hops: int = 0, depth: int = 0) -> _Val:
        key = (rel, name)
        if hops == 0 and depth == 0 and key in self._names:
            return self._names[key]
        bind = self.files[rel].binds.get(name)
        if bind is None:
            val = _Val("unbound", rel, name)
        else:
            val = self._bind_val(rel, name, bind, hops, depth + 1)
        if hops == 0 and depth == 0:
            self._names[key] = val
        return val

    def _bind_val(self, rel: str, name: str, bind: _Bind, hops: int, depth: int) -> _Val:
        if depth > _MAX_DEPTH:
            return UNRESOLVED
        if bind.kind == "require":
            return self._module_val(rel, bind.spec or "", bind.members, hops, depth + 1)
        if bind.kind == "call":
            role = self._role(rel, bind)
            if role is not None:
                return _Val(role, rel, name)
            return _Val("call", rel, name, bind=bind)
        if bind.kind == "name":
            head, rest = bind.parts[0], bind.parts[1:]
            if head == name and not rest:
                return OTHER
            val = self.resolve_name(rel, head, hops, depth + 1)
            return self._member_of(val, rest, hops, depth + 1)
        if bind.kind == "func":
            return _Val("func", rel, name, bind=bind)
        if bind.kind == "object":
            return _Val("object", rel, name, bind=bind)
        return _Val("other", rel, name, bind=bind)

    def _module_val(
        self, rel: str, spec: str, members: tuple[str, ...], hops: int, depth: int
    ) -> _Val:
        if not spec.startswith("."):
            return _Val("ext", spec=spec, members=members)
        target = self._resolve_spec(rel, spec)
        if target is None or hops >= limits.IMPORT_HOPS:
            return UNRESOLVED
        return self._export_val(target, members, hops + 1, depth + 1)

    def _export_val(self, target: str, members: tuple[str, ...], hops: int, depth: int) -> _Val:
        if depth > _MAX_DEPTH:
            return UNRESOLVED
        f = self.files[target]
        if not members:
            if f.default is not None:
                return self._bind_val(target, "<default>", f.default, hops, depth + 1)
            return _Val("exports", target) if f.named else UNRESOLVED
        head, rest = members[0], members[1:]
        if head == "default" and "default" not in f.named:
            return self._member_of(self._export_val(target, (), hops, depth + 1), rest, hops, depth)
        if head in f.named:
            val = self._bind_val(target, f"<export {head}>", f.named[head], hops, depth + 1)
        elif f.default is not None:
            whole = self._bind_val(target, "<default>", f.default, hops, depth + 1)
            val = self._member_of(whole, (head,), hops, depth + 1)
        else:
            return UNRESOLVED
        return self._member_of(val, rest, hops, depth + 1)

    def _member_of(self, val: _Val, rest: tuple[str, ...], hops: int, depth: int) -> _Val:
        if not rest:
            return val
        if depth > _MAX_DEPTH:
            return UNRESOLVED
        if val.kind == "ext":
            return _Val("ext", spec=val.spec, members=val.members + rest)
        if val.kind == "unbound":
            return _Val("unbound", val.file, ".".join((val.name, *rest)))
        if val.kind == "exports":
            return self._export_val(val.file, rest, hops, depth + 1)
        if val.kind == "object" and val.bind is not None:
            tokens = self.files[val.file].tokens
            props, _spread = _object(tokens, val.bind.open)
            prop = props.get(rest[0])
            if prop is None:
                return UNRESOLVED
            inner = _expr(tokens, prop[0], prop[1])
            got = self._bind_val(val.file, f"<prop {rest[0]}>", inner, hops, depth + 1)
            return self._member_of(got, rest[1:], hops, depth + 1)
        return UNRESOLVED if val.kind == "unresolved" else OTHER

    def _module_of(self, rel: str, name: str) -> tuple[str, tuple[str, ...]] | None:
        """(package, members) a name is bound to by ``require``/``import`` of a package."""
        bind = self.files[rel].binds.get(name)
        if bind is None:
            return ("express", ()) if name == "express" else None
        if bind.kind == "require" and bind.spec and not bind.spec.startswith("."):
            return bind.spec, bind.members
        return None

    def _role(self, rel: str, bind: _Bind) -> str | None:
        """``app`` for ``express()``, ``router`` for ``express.Router()`` / bound ``Router()``."""
        if bind.spec is not None:
            module, members = bind.spec, bind.members
        else:
            head = self._module_of(rel, bind.parts[0])
            if head is None:
                return None
            module, members = head[0], head[1] + bind.parts[1:]
        if module != "express":
            return None
        if members == ():
            return "app"
        if members == ("Router",):
            return "router"
        return None

    # -- middleware classification -----------------------------------------------------------

    def _call_effect(
        self,
        f: _File,
        bind: _Bind,
        trailing: Sequence[str],
        *,
        marker: str,
        ev_file: str,
        line: int,
    ) -> _Effect | None:
        """What a middleware call (``rateLimit({...})``, ``passport.authenticate('jwt')``,
        ``express.json({limit})``, ``upload.single('f')``) does, or None."""
        tokens = f.tokens
        parts = bind.parts
        if bind.spec is not None:
            module: str | None = bind.spec if not bind.spec.startswith(".") else None
            members = bind.members
        else:
            head = self._module_of(f.rel, parts[0]) if parts else None
            module, members = (head[0], head[1] + parts[1:]) if head else (None, parts[1:])
        final = parts[-1] if parts else (members[-1] if members else "")
        lead = parts[0] if parts else ""

        def eff(kind: str, **kw) -> _Effect:
            return _Effect(kind, ev_file, line, marker=marker, **kw)

        first = split_call(tokens, bind.open)
        if final == "authenticate" and (module == "passport" or lead == "passport"):
            strategy = _single_str(tokens, *first[0]) if first else None
            if strategy == "local":
                return eff("login_local")
            return eff("auth", strength="explicit", bearer=strategy in BEARER_STRATEGIES)
        if (
            module in LIMITER_MODULES
            or final in LIMITER_CALLS
            or limit_word(final)
            or (final == "prevent" and "brute" in lead.lower())
        ):
            return eff("limit")
        if (
            module in CSRF_MODULES
            or final in ("csurf", "doubleCsrfProtection")
            or (final == "csrf" and (module == "lusca" or lead == "lusca"))
        ):
            return eff("csrf")
        parser = members[-1] if members else final
        if (module in ("express", "body-parser") or lead in ("express", "bodyParser")) and (
            parser in PARSERS and (members or len(parts) >= 2)
        ):
            return eff("body", body=PARSERS[parser], limit=self._parser_limit(tokens, first))
        if module == "multer" or lead == "multer" or "multer" in trailing:
            return eff("body", body="multipart")
        head_bind = f.binds.get(lead)
        if head_bind is not None and head_bind.kind == "call" and len(parts) >= 2:
            inner = self._module_of(f.rel, head_bind.parts[0]) if head_bind.parts else None
            if (inner and inner[0] == "multer") or head_bind.parts[:1] == ("multer",):
                return eff("body", body="multipart")
        if module in AUTH_MODULES:
            return eff("auth", strength="explicit", bearer=True)
        if final in EXPLICIT_NAMES:
            return eff("auth", strength="explicit", bearer=final in ("expressjwt", "checkJwt"))
        if module in NON_GUARD_MODULES or final in NON_GUARD_NAMES:
            return _NON_GUARD
        if auth_word(final):
            return eff("auth")
        return None

    def _parser_limit(self, tokens: Sequence[Token], args: list[tuple[int, int]]) -> str | None:
        if not args or not _p(tokens, args[0][0], "{"):
            return None
        props, _spread = _object(tokens, args[0][0])
        prop = props.get("limit")
        if prop is None:
            return None
        value = _lit(tokens, prop[0], prop[1])
        if isinstance(value, str):
            return value
        if isinstance(value, int | float) and not isinstance(value, bool):
            return str(value)
        return None

    def _by_name(self, dotted: str, ev_file: str, line: int) -> list[_Effect]:
        if dotted.startswith("require("):  # a require path is a string, never an identifier
            return []
        final = dotted.rsplit(".", 1)[-1]

        def eff(kind: str, **kw) -> list[_Effect]:
            return [_Effect(kind, ev_file, line, marker=dotted, **kw)]

        if limit_word(final) or (final == "prevent" and "brute" in dotted.lower()):
            return eff("limit")
        if final == "doubleCsrfProtection":
            return eff("csrf")
        if final in EXPLICIT_NAMES:
            return eff("auth", strength="explicit", bearer=final in ("expressjwt", "checkJwt"))
        if final in NON_GUARD_NAMES:
            return []
        if auth_word(final):
            return eff("auth")
        return []

    def _body(self, rel: str, fn: _Func) -> _Body:
        """Body facts, once per function. Every file has a budget of token visits (a few times
        its size): handlers nested inside handlers would otherwise be read once per level."""
        key = (rel, fn.body[0])
        if key not in self._bodies:
            tokens = self.files[rel].tokens
            bs, be = _body_range(tokens, fn)
            budget = self._budget.get(rel, _BODY_BUDGET_FACTOR * len(tokens) + _BODY_BUDGET_MIN)
            if be - bs > budget:
                self._bodies[key] = _Body()
            else:
                self._budget[rel] = budget - (be - bs)
                self._bodies[key] = _scan_body(tokens, fn, bs, be)
        return self._bodies[key]

    def _scopes(self, rel: str, fn: _Func) -> tuple[_Scope, ...]:
        """The path scopes of a guard function's rejections, once per function, within a
        per-file step budget (past it every scope is unknown)."""
        key = (rel, fn.body[0])
        if key not in self._scopes_of:
            body = self._body(rel, fn)
            if not body.rejections:
                self._scopes_of[key] = ()
            else:
                tokens = self.files[rel].tokens
                bs, be = _body_range(tokens, fn)
                budget = self._scope_budget.get(
                    rel, _SCOPE_BUDGET_FACTOR * len(tokens) + _SCOPE_BUDGET_MIN
                )
                walker = _PathScopes(tokens, body, bs, be, budget)
                self._scopes_of[key] = walker.scopes()
                self._scope_budget[rel] = walker.budget
        return self._scopes_of[key]

    def _func_effect(
        self, rel: str, fn: _Func, *, marker: str, ev_file: str, line: int
    ) -> _Effect | None:
        body = self._body(rel, fn)
        if body.limiter_wrapper:
            return _Effect("limit", ev_file, line, marker=marker)
        if body.guard:
            scopes = self._scopes(rel, fn)
            return _Effect(
                "auth", ev_file, line, marker=marker, bearer=body.reads_auth, scopes=scopes
            )
        return None

    def _value_effects(
        self, f: _File, val: _Val, dotted: str, line: int, *, foreign: bool
    ) -> list[_Effect]:
        if val.kind in ("app", "router"):
            return [_Effect("mount", f.rel, line, marker=dotted, ref=(val.file, val.name))]
        if val.kind == "call" and val.bind is not None:
            got = self._call_effect(
                self.files[val.file], val.bind, (), marker=dotted, ev_file=f.rel, line=line
            )
            if got is _NON_GUARD:
                return []
            return [got] if got is not None else self._by_name(dotted, f.rel, line)
        if val.kind == "func" and val.bind is not None and val.bind.func is not None:
            named = self._by_name(dotted, f.rel, line)
            if named and (named[0].kind in ("limit", "csrf") or named[0].strength == "explicit"):
                if named[0].kind == "auth":  # a named guard is still scoped by its own body
                    scopes = self._scopes(val.file, val.bind.func)
                    return [replace(named[0], scopes=scopes)] if scopes else named
                return named
            got = self._func_effect(
                val.file, val.bind.func, marker=dotted, ev_file=f.rel, line=line
            )
            return [got] if got is not None else named
        if val.kind == "ext":
            if dotted.startswith("require("):  # a package's name is not an identifier either
                return []
            if val.spec in LIMITER_MODULES:
                return [_Effect("limit", f.rel, line, marker=dotted)]
            if val.spec in AUTH_MODULES:
                return [
                    _Effect("auth", f.rel, line, marker=dotted, strength="explicit", bearer=True)
                ]
            if val.spec in NON_GUARD_MODULES:
                return []
            return self._by_name(dotted, f.rel, line)
        if val.kind == "unresolved" or (foreign and val.kind in ("object", "exports", "other")):
            named = self._by_name(dotted, f.rel, line)
            if named and (named[0].kind == "limit" or named[0].strength == "explicit"):
                return named
            return [_Effect("unknown", f.rel, line, marker=dotted)]
        return self._by_name(dotted, f.rel, line)

    def _effects(self, f: _File, s: int, e: int, depth: int = 0) -> list[_Effect]:
        """Effects of one ``use`` argument or chain member (token range ``[s, e)``)."""
        tokens = f.tokens
        while s < e and _p(tokens, s, "..."):  # a loop: hostile files repeat the spread
            s += 1
        if s >= e:
            return []
        line = tokens[s].line
        if _p(tokens, s, "[") and match_close(tokens, s) == e - 1:
            if depth >= _MAX_ARRAY_DEPTH:
                return []
            out: list[_Effect] = []
            for a, b in split_call(tokens, s):
                out.extend(self._effects(f, a, b, depth + 1))
            return out
        fn = _func_at(tokens, s, e)
        if fn is not None:
            got = self._func_effect(f.rel, fn, marker="inline_guard", ev_file=f.rel, line=line)
            if got is not None and got.kind == "limit":
                got = _Effect("limit", f.rel, line, marker="inline_limiter")
            return [got] if got is not None else []
        if tokens[s].kind != "id":
            return []
        bind = _expr(tokens, s, e)
        if bind.kind == "require":
            dotted = f"require('{bind.spec}')"
            val = self._module_val(f.rel, bind.spec or "", bind.members, 0, 0)
            return self._value_effects(f, val, dotted, line, foreign=True)
        if bind.kind == "name":
            if _expr_end(tokens, s, e) != e:
                return []
            dotted = ".".join(bind.parts)
            head = f.binds.get(bind.parts[0])
            foreign = (
                head is not None and head.kind == "require" and (head.spec or "").startswith(".")
            )
            val = self._member_of(self.resolve_name(f.rel, bind.parts[0]), bind.parts[1:], 0, 1)
            return self._value_effects(f, val, dotted, line, foreign=foreign)
        if bind.kind == "call":
            trailing: list[str] = []
            j = match_close(tokens, bind.open) + 1
            while (
                0 < j < e and _p(tokens, j, ".") and _id(tokens, j + 1) and _p(tokens, j + 2, "(")
            ):
                trailing.append(tokens[j + 1].value)
                close = match_close(tokens, j + 2)
                if close < 0:
                    break
                j = close + 1
            dotted = ".".join(bind.parts) if bind.parts else f"require('{bind.spec}')"
            got = self._call_effect(f, bind, trailing, marker=dotted, ev_file=f.rel, line=line)
            return [got] if got is not None and got is not _NON_GUARD else []
        return []

    # -- events ------------------------------------------------------------------------------

    def _paths(self, f: _File, s: int, e: int) -> list[tuple[str, bool]]:
        tokens = f.tokens
        if e - s == 1:
            t = tokens[s]
            sv = string_value(t)
            if sv is not None:
                return [(sv, False)]
            if t.kind == "regex":
                return [(t.value, True)]
            if t.kind == "id":
                bind = f.binds.get(t.value)
                if bind is not None and bind.kind == "lit":
                    single = _single_token_expr(tokens, bind.at)
                    sv = string_value(tokens[bind.at]) if single else None
                    if sv is not None:
                        return [(sv, False)]
            return []
        if _p(tokens, s, "[") and match_close(tokens, s) == e - 1:
            out: list[tuple[str, bool]] = []
            for a, b in split_call(tokens, s):
                if b - a != 1:
                    continue
                sv = string_value(tokens[a])
                if sv is not None:
                    out.append((sv, False))
                elif tokens[a].kind == "regex":
                    out.append((tokens[a].value, True))
            return out
        return []

    def _use_paths(self, f: _File, s: int, e: int, nargs: int) -> list[str | None] | None:
        """The ``use`` path(s) in the first argument, ``[None]`` for a path we cannot read, or
        None when the first argument is middleware."""
        tokens = f.tokens
        t = tokens[s]
        if e - s == 1:
            sv = string_value(t)
            if sv is not None:
                return [sv]
            if t.kind in ("regex", "tpl"):
                return [None]
            if t.kind == "id" and nargs >= 2:
                bind = f.binds.get(t.value)
                if bind is not None and bind.kind == "lit":
                    single = _single_token_expr(tokens, bind.at)
                    sv = string_value(tokens[bind.at]) if single else None
                    if sv is not None:
                        return [sv]
                    if tokens[bind.at].kind in ("str", "tpl"):
                        return [None]
                if bind is None or bind.kind in ("name", "other"):
                    if t.value.lower().endswith(_PATHY_SUFFIXES):
                        return [None]
            return None
        if _p(tokens, s, "[") and match_close(tokens, s) == e - 1:
            items = [_single_str(tokens, a, b) for a, b in split_call(tokens, s)]
            if items and all(i is not None for i in items):
                return list(items)
            return None
        if t.kind in ("str", "tpl"):
            return [None]  # '/api' + version
        if t.kind == "id" and nargs >= 2:
            bind = _expr(tokens, s, e)
            if (
                bind.kind == "name"
                and _expr_end(tokens, s, e) == e
                and bind.parts[-1].lower().endswith(_PATHY_SUFFIXES)
            ):
                return [None]
        return None

    def _handler(self, f: _File, s: int, e: int) -> tuple[str | None, int | None, _Body | None]:
        """(name, function line in this file, body facts) of a route's last argument."""
        tokens = f.tokens
        fn = _func_at(tokens, s, e)
        if fn is not None:
            return fn.name, fn.line, self._body(f.rel, fn)
        if tokens[s].kind != "id":
            return None, None, None
        bind = _expr(tokens, s, e)
        if bind.kind == "name" and _expr_end(tokens, s, e) == e:
            val = self._member_of(self.resolve_name(f.rel, bind.parts[0]), bind.parts[1:], 0, 1)
            name = ".".join(bind.parts)
            if val.kind == "func" and val.bind is not None and val.bind.func is not None:
                fn = val.bind.func
                line = fn.line if val.file == f.rel else None
                return name, line, self._body(val.file, fn)
            return name, None, None
        if bind.kind == "call":  # asyncHandler(async (req, res) => {...})
            for a, b in split_call(tokens, bind.open):
                fn = _func_at(tokens, a, b)
                if fn is not None:
                    return fn.name, fn.line, self._body(f.rel, fn)
            return None, None, None
        return None, None, None

    def _route_ev(
        self, f: _File, order: int, line: int, method: str, paths, args: list[tuple[int, int]]
    ) -> _RouteEv:
        chain: list[_Effect] = []
        for a, b in args[:-1]:
            chain.extend(self._effects(f, a, b))
        handler, handler_line, body = self._handler(f, *args[-1])
        methods = ["*"] if method == "all" else [method.upper()]
        return _RouteEv(f.rel, order, line, methods, paths, chain, handler, handler_line, body)

    def _collect(self, f: _File) -> None:
        tokens = f.tokens
        for i, recv, member, open_, _fid in f.member_calls:
            if member not in VERBS and member not in ("use", "route"):
                continue
            val = self.resolve_name(f.rel, recv)
            if val.kind not in ("app", "router"):
                continue
            ref = (val.file, val.name)
            bucket = self.events.setdefault(ref, [])
            args = split_call(tokens, open_)
            if not args:
                continue
            if member == "use":
                paths = self._use_paths(f, *args[0], len(args))
                middleware = args[1:] if paths is not None else args
                effects: list[_Effect] = []
                for a, b in middleware:
                    effects.extend(self._effects(f, a, b))
                    self._static_site(f, a, b, paths)
                bucket.append(_UseEv(f.rel, i, paths if paths is not None else [""], effects))
            elif member == "route":
                paths = self._paths(f, *args[0])
                j = match_close(tokens, open_) + 1
                while (
                    0 < j and _p(tokens, j, ".") and _id(tokens, j + 1) and _p(tokens, j + 2, "(")
                ):
                    verb = tokens[j + 1].value
                    vargs = split_call(tokens, j + 2)
                    if verb in VERBS and vargs and paths:
                        line = tokens[j + 1].line
                        bucket.append(self._route_ev(f, j, line, verb, paths, vargs))
                    close = match_close(tokens, j + 2)
                    if close < 0:
                        break
                    j = close + 1
            elif len(args) >= 2:
                paths = self._paths(f, *args[0])
                if paths:
                    line = tokens[i + 2].line
                    bucket.append(self._route_ev(f, i, line, member, paths, args[1:]))

    # -- the mount walk ----------------------------------------------------------------------

    def _walk(
        self,
        ref: tuple[str, str],
        prefix: str,
        status: str,
        via_import: bool,
        inherited: tuple[_Entry, ...],
        stack: frozenset[tuple[str, str]],
        level: str,
    ) -> None:
        if ref in stack or len(stack) >= _MAX_MOUNT_DEPTH:
            return
        self.visited.add(ref)
        stack = stack | {ref}
        entries = list(inherited)
        for ev in self.events.get(ref, ()):
            self._walk_budget -= 1
            if self._walk_budget < 0:
                return
            if isinstance(ev, _RouteEv):
                self._emit(ev, prefix, status, via_import or ev.file != ref[0], entries)
                continue
            for path in ev.paths:
                if path is None:
                    scope: str | None = None
                    base: str | None = None
                elif path in ("", "/"):
                    scope, base = "", prefix
                else:
                    scope = base = join_paths(prefix, path)
                for eff in ev.effects:
                    if eff.kind == "mount" and eff.ref is not None:
                        child = UNKNOWN_PREFIX if path is None else join_paths(prefix, path or "")
                        child_via = via_import or eff.ref[0] != ev.file
                        self._walk(
                            eff.ref, child, status, child_via, tuple(entries), stack, "router"
                        )
                        continue
                    _keep(entries, _Entry(scope, eff, level, base))
                    if level == "app" and status == "resolved":
                        if eff.kind == "auth" and not all(
                            s.unknown for s in eff.scopes or [_Scope()]
                        ):
                            self.app_guards.append(eff.evidence("app"))
                        elif eff.kind == "limit":
                            self.app_limiters.append(eff.evidence("app"))
                        elif eff.kind == "csrf" and scope == "":
                            self.csrf_global = "protected"

    def _emit(
        self, ev: _RouteEv, prefix: str, status: str, via_import: bool, entries: list[_Entry]
    ) -> None:
        for path, pattern in ev.paths:
            if len(self.routes) >= ROUTE_BUDGET:
                return
            if pattern:
                full = path if prefix in ("", "/") else prefix + path
            else:
                full = join_paths(prefix, path)
            if status == "unmounted":
                path_status = "unmounted"
            elif full.startswith(UNKNOWN_PREFIX):
                path_status = "prefix_unknown"
            elif pattern:
                path_status = "pattern"
            else:
                path_status = "resolved"
            self.routes.append(
                self._route(ev, full, path_status, pattern, via_import, entries, prefix)
            )

    def _route(
        self,
        ev: _RouteEv,
        full: str,
        path_status: str,
        pattern: bool,
        via_import: bool,
        entries: list[_Entry],
        prefix: str = "",
    ) -> Route:
        route_auth: list[Evidence] = []
        app_auth: list[Evidence] = []
        route_lim: list[Evidence] = []
        router_lim: list[Evidence] = []
        app_lim: list[Evidence] = []
        csrf: list[Evidence] = []
        parsers: list[_Effect] = []
        unknown = False
        bearer = False
        login_local = False
        for entry in entries:
            eff = entry.effect
            hit = None if pattern and entry.scope not in ("", None) else _applies(entry.scope, full)
            if hit and eff.scopes:
                hit = _covers(eff.scopes, entry.base, full, pattern)
            if eff.kind in ("auth", "unknown"):
                if eff.kind == "auth" and hit:
                    app_auth.append(eff.evidence(entry.level))
                    bearer |= eff.bearer
                elif hit is not False:
                    unknown = True
            elif not hit:
                continue
            elif eff.kind == "limit":
                (router_lim if entry.level == "router" else app_lim).append(
                    eff.evidence(entry.level)
                )
            elif eff.kind == "csrf":
                csrf.append(eff.evidence(entry.level))
            elif eff.kind == "body":
                parsers.append(eff)
        chain_parsers: list[_Effect] = []
        for eff in ev.chain:
            if eff.kind == "auth":
                covered = _covers(eff.scopes, prefix, full, pattern)
                if covered is None:
                    unknown = True
                if not covered:
                    continue
                route_auth.append(eff.evidence("route"))
                bearer |= eff.bearer
            elif eff.kind == "limit":
                route_lim.append(eff.evidence("route"))
            elif eff.kind == "csrf":
                csrf.append(eff.evidence("route"))
            elif eff.kind == "body":
                chain_parsers.append(eff)
            elif eff.kind == "login_local":
                login_local = True
            elif eff.kind == "unknown":
                unknown = True
        body = ev.body
        if body is not None:
            if body.jwt_verify:
                route_auth.append(Evidence("jwt.verify", "route", "heuristic", ev.file, ev.line))
            if body.user_check:
                route_auth.append(Evidence("req.user", "route", "heuristic", ev.file, ev.line))
            bearer |= body.reads_auth
        edge = self.edge
        auth = resolve_auth(route_auth, [], app_auth, unknown=unknown, edge=edge.auth)
        rate = resolve_limit(route_lim, router_lim, app_lim, exempt=False, edge=edge.limit)
        cookie = body is not None and (body.reads_cookies or body.reads_session)
        if csrf:
            csrf_state = State("protected", cap_evidence(csrf))
        elif bearer and not cookie:
            csrf_state = State("not_needed")
        else:
            csrf_state = State("unknown")
        kinds, body_limit = self._body_kinds(parsers, chain_parsers, body)
        markers: set[str] = set()
        if body is not None:
            for flag in ("reads_password", "session_write", "session_rotated"):
                if getattr(body, flag):
                    markers.add(flag)
            if body.webhook:
                markers.add("webhook_signature")
        if self.limiter_imported and rate.state in ("none", "edge"):
            markers.add("limiter_unapplied")
        login = login_local or (body is not None and (body.reads_password or body.login_call))
        return make_route(
            self.app,
            methods=ev.methods,
            path=full,
            path_status=path_status,
            handler=ev.handler,
            file=ev.file,
            line=ev.line,
            handler_line=ev.handler_line,
            auth=auth,
            rate_limit=rate,
            csrf=csrf_state,
            body=kinds,
            body_limit=body_limit,
            write_marker=body is not None and body.write_call,
            login_handler=login,
            markers=markers,
            via_import=via_import,
        )

    @staticmethod
    def _body_kinds(
        parsers: list[_Effect], chain: list[_Effect], body: _Body | None
    ) -> tuple[list[str], str | None]:
        kinds = {p.body for p in chain}
        used = list(chain)
        if body is not None:
            if body.reads_body:
                readers = [p for p in parsers if p.body != "multipart"]
                used.extend(readers)
                kinds.update(p.body for p in readers)
                if not kinds - {"multipart", "query"}:
                    kinds.add("json")
            if body.reads_files:
                kinds.add("multipart")
            if body.reads_query:
                kinds.add("query")
        limit = None
        for wanted in ("json", "form", "raw"):
            if wanted in kinds:
                limit = next(
                    (p.limit for p in reversed(used) if p.body == wanted and p.limit), None
                )
                break
        return [k for k in BODY_KINDS if k in kinds], limit

    # -- sites -------------------------------------------------------------------------------

    def _site(self, kind: str, rel: str, line: int, data: dict) -> None:
        self.sites.append(Site(kind, rel, line, self.app.id, FRAMEWORK, data))

    def _obj_arg(self, f: _File, s: int, e: int):
        """(props, spread) of an inline object literal or a name bound to one in this file."""
        tokens = f.tokens
        if _p(tokens, s, "{") and match_close(tokens, s) == e - 1:
            return _object(tokens, s)
        if e - s == 1 and tokens[s].kind == "id":
            bind = f.binds.get(tokens[s].value)
            if bind is not None and bind.kind == "object":
                return _object(tokens, bind.open)
        return None

    def _prop_lit(self, f: _File, prop: tuple[int, int, int] | None) -> object:
        if prop is None:
            return NOT
        tokens = f.tokens
        value = _lit(tokens, prop[0], prop[1])
        if value is NOT and prop[1] - prop[0] == 1 and tokens[prop[0]].kind == "id":
            bind = f.binds.get(tokens[prop[0]].value)  # maxAge: ONE_YEAR
            if bind is not None and bind.kind in ("lit", "other"):
                end = _expr_end(tokens, bind.at, len(tokens), cap=_FOLD_MAX_TOKENS)
                value = _lit(tokens, bind.at, end)
        return value

    def _static_site(self, f: _File, s: int, e: int, paths: list[str | None] | None) -> None:
        tokens = f.tokens
        if not tokens[s].kind == "id":
            return
        bind = _expr(tokens, s, e)
        if bind.kind == "name" and len(bind.parts) == 1:
            inner = f.binds.get(bind.parts[0])
            if inner is None or inner.kind != "call":
                return
            bind = inner
        if bind.kind != "call" or not bind.parts:
            return
        head = self._module_of(f.rel, bind.parts[0])
        module = head[0] if head else None
        final = bind.parts[-1]
        mount = next((p for p in paths or () if p), None) or "/"
        if final == "serveIndex" or module == "serve-index":
            self._site("static", f.rel, tokens[s].line, {"mount": mount, "reason": "serve_index"})
            return
        is_static = (len(bind.parts) == 2 and bind.parts == ("express", "static")) or (
            module == "serve-static" or final == "serveStatic"
        )
        if not is_static:
            return
        args = split_call(tokens, bind.open)
        if len(args) < 2:
            return
        opts = self._obj_arg(f, *args[1])
        if opts is not None and self._prop_lit(f, opts[0].get("dotfiles")) == "allow":
            self._site("static", f.rel, tokens[s].line, {"mount": mount, "reason": "dotfiles"})

    def _lib_of(self, f: _File, callee: str) -> str | None:
        head = self._module_of(f.rel, callee)
        if head is not None:
            module, members = head
            if module in ("express-session", "cookie-session", "cors") and not members:
                return module
            return None
        if f.binds.get(callee) is not None:
            return None
        return {
            "session": "express-session",
            "expressSession": "express-session",
            "cookieSession": "cookie-session",
            "cors": "cors",
        }.get(callee)

    def _session_site(self, f: _File, lib: str, line: int, args: list[tuple[int, int]]) -> None:
        if args:
            opts = self._obj_arg(f, *args[0])
            if opts is None:
                return
            props, spread = opts
        else:
            props, spread = {}, False
        settings: list[dict] = []

        def flag(setting: str, prop, value, expected) -> None:
            explicit = prop is not None
            settings.append(
                {
                    "setting": setting,
                    "value": value if explicit else None,
                    "expected": expected,
                    "line": prop[2] if explicit else line,
                    "explicit": explicit,
                }
            )

        if lib == "express-session":
            cookie = props.get("cookie")
            cprops: dict = {}
            cspread = spread
            if cookie is not None:
                inner = self._obj_arg(f, cookie[0], cookie[1])
                if inner is None:
                    cprops, cspread = {}, True  # a cookie object we cannot read
                else:
                    cprops, cspread = inner
            secure = cprops.get("secure")
            secure_v = self._prop_lit(f, secure)
            if secure is None and not cspread:
                flag("cookie.secure", None, None, True)
            elif secure is not None and secure_v in (False, None):
                flag("cookie.secure", secure, secure_v, True)
            http_only = cprops.get("httpOnly")
            if http_only is not None and self._prop_lit(f, http_only) is False:
                flag("cookie.httpOnly", http_only, False, True)
            same_site = cprops.get("sameSite")
            same_v = self._prop_lit(f, same_site)
            if isinstance(same_v, str) and same_v.lower() == "none" and secure_v is not True:
                flag("cookie.sameSite", same_site, same_v, "lax")
            save = props.get("saveUninitialized")
            if save is not None and self._prop_lit(f, save) is True:
                flag("saveUninitialized", save, True, False)
            max_age = cprops.get("maxAge")
        else:
            secure = props.get("secure")
            secure_v = self._prop_lit(f, secure)
            if secure is None and not spread:
                flag("secure", None, None, True)
            elif secure is not None and secure_v in (False, None):
                flag("secure", secure, secure_v, True)
            http_only = props.get("httpOnly")
            if http_only is not None and self._prop_lit(f, http_only) is False:
                flag("httpOnly", http_only, False, True)
            max_age = props.get("maxAge")
        if settings:
            self._site(
                "cookie_config", f.rel, line, {"lib": lib, "dev": False, "settings": settings}
            )
        ms = self._prop_lit(f, max_age)
        if max_age is not None and isinstance(ms, int | float) and not isinstance(ms, bool):
            seconds = int(round(ms / 1000))
            self._site(
                "session_lifetime", f.rel, max_age[2], {"setting": "maxAge", "seconds": seconds}
            )

    def _cors_site(self, f: _File, line: int, args: list[tuple[int, int]]) -> None:
        tokens = f.tokens
        props: dict = {}
        if args:
            opts = self._obj_arg(f, *args[0])
            if opts is None:
                return
            props = opts[0]
        origin = props.get("origin")
        mode = None
        if origin is None:
            mode = "star"
        else:
            value = self._prop_lit(f, origin)
            s, e = origin[0], origin[1]
            if value == "*":
                mode = "star"
            elif value is True:
                mode = "reflect"
            elif _p(tokens, s, "[") and match_close(tokens, s) == e - 1:
                items = [_single_str(tokens, a, b) for a, b in split_call(tokens, s)]
                mode = "star" if "*" in items else None
            else:
                fn = _func_at(tokens, s, e)
                if fn is None and e - s == 1 and tokens[s].kind == "id":
                    bind = f.binds.get(tokens[s].value)
                    fn = bind.func if bind is not None and bind.kind == "func" else None
                if fn is not None and _always_accepts(tokens, fn):
                    mode = "reflect"
        if mode is None:
            return
        credentials = self._prop_lit(f, props.get("credentials")) is True
        self._site("cors", f.rel, line, {"mode": mode, "credentials": credentials})

    def _header_mode(self, f: _File, s: int, e: int) -> str | None:
        tokens = f.tokens
        sv = _single_str(tokens, s, e)
        if sv is not None:
            return "star" if sv.strip() == "*" else None
        if e - s > _HEADER_ARG_MAX:
            return None
        has_origin = False
        for j in range(s, e):
            t = tokens[j]
            if t.kind == "punct" and t.value in ("?", "||", "&&", "??"):
                return None
            if t.kind in ("id", "str") and t.value.lower() == "origin":
                has_origin = True
        return "reflect" if has_origin else None

    def _file_sites(self, f: _File) -> None:
        tokens = f.tokens
        for spec, line in f.imports:
            if spec in LIMITER_MODULES:
                self.limiter_imported = True
                self._limiter_imports.setdefault(spec, (f.rel, line))
        for i, callee, open_ in f.plain_calls:
            lib = self._lib_of(f, callee)
            if lib is None:
                continue
            args = split_call(tokens, open_)
            if lib == "cors":
                self._cors_site(f, tokens[i].line, args)
            else:
                self._session_site(f, lib, tokens[i].line, args)
        headers: dict[int, list[tuple[str, int, str | None]]] = {}
        for i, _recv, member, open_, fid in f.member_calls:
            args = split_call(tokens, open_)
            if member == "listen" and args:
                host = None
                if len(args) >= 2:
                    host = _single_str(tokens, *args[1])
                else:
                    opts = self._obj_arg(f, *args[0])
                    if opts is not None:
                        host = self._prop_lit(f, opts[0].get("host"))
                if isinstance(host, str) and host in BIND_ALL_HOSTS:
                    self._site("bind_all", f.rel, tokens[i].line, {"host": host, "call": "listen"})
            elif member == "cookie" and len(args) >= 2:
                name = _single_str(tokens, *args[0])
                if name is None:
                    continue
                if len(args) >= 3:
                    opts = self._obj_arg(f, *args[2])
                    if opts is None:
                        continue
                    props, spread = opts
                else:
                    props, spread = {}, False
                missing = []
                for key, label in (("httpOnly", "HttpOnly"), ("secure", "Secure")):
                    prop = props.get(key)
                    if prop is None and spread:
                        continue
                    value = self._prop_lit(f, prop)
                    if prop is None or value in (False, None):
                        missing.append(label)
                if missing:
                    self._site(
                        "set_cookie", f.rel, tokens[i].line, {"name": name, "missing": missing}
                    )
            elif member in ("header", "setHeader", "set") and len(args) >= 2:
                header = _single_str(tokens, *args[0])
                if header is None or header.lower() not in (ACAO, ACAC):
                    continue
                if header.lower() == ACAO:
                    mode = self._header_mode(f, *args[1])
                    headers.setdefault(fid, []).append(("origin", tokens[i].line, mode))
                else:
                    value = _lit(tokens, *args[1])
                    creds = value is True or (isinstance(value, str) and value.lower() == "true")
                    headers.setdefault(fid, []).append(
                        ("creds", tokens[i].line, "true" if creds else None)
                    )
        for items in headers.values():
            origin = next(
                ((line, mode) for kind, line, mode in items if kind == "origin" and mode), None
            )
            if origin is None:
                continue
            creds = any(kind == "creds" and mode for kind, _line, mode in items)
            self._site("cors", f.rel, origin[0], {"mode": origin[1], "credentials": creds})

    # -- the whole root ----------------------------------------------------------------------

    def run(self) -> AdapterResult:
        for rel in sorted(self.files):
            self._file_sites(self.files[rel])
        for spec in LIMITER_MODULES:
            if spec in self._limiter_imports:
                rel, line = self._limiter_imports[spec]
                self._site("limiter_import", rel, line, {"lib": spec})
        for rel in sorted(self.files):
            self._collect(self.files[rel])
        self._walk_budget = _WALK_BUDGET_FACTOR * sum(map(len, self.events.values())) + 10_000
        for ref, events in self.events.items():
            events.sort(key=lambda ev, owner=ref[0]: (ev.file != owner, ev.file, ev.order))
        roles: list[tuple[str, int, str, str]] = []  # (file, bind index, name, role)
        for rel in sorted(self.files):
            for name, bind in self.files[rel].binds.items():
                if bind.kind == "call":
                    role = self._role(rel, bind)
                    if role is not None:
                        roles.append((rel, bind.at, name, role))
        roles.sort()
        mounted = {
            eff.ref
            for events in self.events.values()
            for ev in events
            if isinstance(ev, _UseEv)
            for eff in ev.effects
            if eff.kind == "mount"
        }
        for rel, _at, name, role in roles:
            ref = (rel, name)
            if role == "app" and ref not in mounted:
                self._walk(ref, "", "resolved", False, (), frozenset(), "app")
        left = [(rel, name) for rel, _at, name, _role in roles if (rel, name) not in self.visited]
        children = {
            eff.ref
            for ref in left
            for ev in self.events.get(ref, ())
            if isinstance(ev, _UseEv)
            for eff in ev.effects
            if eff.kind == "mount"
        }
        for ref in [r for r in left if r not in children] + left:
            if ref not in self.visited:
                self._walk(ref, "", "unmounted", False, (), frozenset(), "router")
        self.app.routes = len(self.routes)
        self.app.guards = cap_evidence(self.app_guards)
        self.app.limiters = cap_evidence(self.app_limiters)
        self.app.csrf_global = self.csrf_global
        self.sites.sort(key=lambda s: (s.file, s.line, s.kind))
        return AdapterResult(app=self.app, routes=self.routes, sites=self.sites)


def adapt(root: AppRoot, corpus: Corpus, edge: Edge) -> AdapterResult:
    """Express routes, apps and settings sites under ``root`` (spec §5.3.4, §5.2, §6.4, §6.5)."""
    return _Express(root, corpus, edge).run()
