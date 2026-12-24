"""Next.js adapter (spec §5.3.5, §5.2 Next.js row): pages-router API routes, app-router route
handlers, server actions, and ``middleware.{js,ts}`` as a guard / limiter scoped by
``config.matcher``.

Everything is read from ``jstok`` tokens: nothing is evaluated. Handler facts (auth markers,
limiter calls, body reads, route markers) come from the handler's own token range; a handler
that cannot be located still yields its route, with no handler facts.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Sequence, Set
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

import regex

from app.analyzers.classify import PASSWORD_FIELDS, classes_for, is_login_call
from app.analyzers.guards import auth_word, limit_word, resolve_auth, resolve_limit
from app.analyzers.jstok import Token, match_close, split_call, string_value
from app.analyzers.limits import MATCHER_TIMEOUT_S
from app.analyzers.model import METHODS, App, Evidence, Route, Site, State, app_id_for
from app.analyzers.paths import MAX_PATH, convention_path, matcher_regex, normalize_path
from app.analyzers.routes import AdapterResult, make_route
from app.analyzers.textutil import rx_search, strip_controls

if TYPE_CHECKING:
    from types import ModuleType

    from app.analyzers.corpus import Corpus
    from app.analyzers.detect import AppRoot
    from app.analyzers.guards import Edge
    from app.analyzers.routes.sveltekit import ScopeAt

FRAMEWORK = "nextjs"
ROUTE_METHODS = tuple(m for m in METHODS if m != "*")
PAGES_DIRS = ("pages/api/", "src/pages/api/")
APP_DIRS = ("app/", "src/app/")
ROUTE_FILES = ("route.js", "route.ts")
MIDDLEWARE_FILES = ("middleware.js", "middleware.ts", "src/middleware.js", "src/middleware.ts")
LIMITER_LIBS = ("@upstash/ratelimit",)

# §5.2 Next.js explicit markers (final call names); ``auth()`` is matched as a bare call and
# ``supabase.auth.getUser(`` by its last two components.
EXPLICIT_CALLS = frozenset(
    {
        "getServerSession",
        "getToken",
        "currentUser",
        "withApiAuthRequired",
        "withAuth",
        "clerkMiddleware",
        "authMiddleware",
    }
)
LIMITER_CALLS = frozenset({"isLimited", "rateLimit"})
LIMITER_PAIRS = (("ratelimit", "limit"), ("limiter", "check"))
# §6.3 signature markers, as call names, identifiers and header strings.
SIGNATURE_CALLS = frozenset(
    {"constructEvent", "construct_event", "timingSafeEqual", "createHmac", "compare_digest"}
)
SIGNATURE_IDS = frozenset({"verify_signature", "svix", "Svix"})
SIGNATURE_HEADERS = ("x-hub-signature", "stripe-signature")

_NOT_CALLEES = frozenset(
    {"if", "for", "while", "switch", "catch", "function", "return", "typeof", "with", "new"}
)
_COMPARE = frozenset({"===", "==", "!==", "!="})
_NEGATED = frozenset({"!==", "!="})
_BINDING_HOPS = 8
# tokens after which a TypeScript type operand (not a function body) follows
_TYPE_OPERAND_START = frozenset((":", "|", "&", "<", ",", "=>"))
_GUARD_LOOKBACK = 200
_MAX_ARRAY_DEPTH = 3  # nested ``Set-Cookie`` value arrays read (like Express's mount arrays)
_HTTPONLY = regex.compile(r"(?i)httponly")
_SECURE = regex.compile(r"(?i)(?<![a-z])secure(?![a-z])")


@dataclass
class _Fn:
    name: str | None
    line: int
    params: list[str | None]
    body: tuple[int, int]  # token range [start, end)
    is_async: bool = False
    wrappers: list[tuple[str, int]] = field(default_factory=list)  # (dotted name, line)


@dataclass
class _Export:
    name: str  # exported name ("default", "GET", "config", …)
    line: int
    start: int | None  # token index of the exported expression / declaration
    local: str | None = None  # `export { local as name }`
    source: str | None = None  # `export { … } from "<source>"`


@dataclass
class _Facts:
    auth: list[Evidence] = field(default_factory=list)
    limit: list[Evidence] = field(default_factory=list)
    body: set[str] = field(default_factory=set)
    markers: set[str] = field(default_factory=set)
    login: bool = False


class _File:
    """One tokenized file: top-level positions, bindings, exports and reverse brackets."""

    def __init__(self, rel: str, tokens: Sequence[Token], text: str) -> None:
        self.rel = rel
        self.toks = tokens
        self.text = text
        self.n = len(tokens)
        self._open: dict[int, int] | None = None
        self._ids: frozenset[str] | None = None
        self._lines: list[str] | None = None
        self.login_cache: dict[str, bool] = {}
        # (floor, ceiling) -> the body's path-derived locals (``sveltekit.path_locals``)
        self.path_cache: dict[tuple[int, int], object] = {}
        self.top = self._top_level()
        self.bindings = self._bindings()
        self.exports = self._exports()

    # --- token access ------------------------------------------------------------------

    def tok(self, i: int) -> Token | None:
        return self.toks[i] if 0 <= i < self.n else None

    def is_punct(self, i: int, value: str) -> bool:
        t = self.tok(i)
        return t is not None and t.kind == "punct" and t.value == value

    def is_id(self, i: int, value: str | None = None) -> bool:
        t = self.tok(i)
        return t is not None and t.kind == "id" and (value is None or t.value == value)

    @property
    def ids(self) -> frozenset[str]:
        if self._ids is None:
            self._ids = frozenset(t.value for t in self.toks if t.kind == "id")
        return self._ids

    def lines(self, first: int, last: int) -> str:
        """Source lines ``first..last`` (1-based, inclusive)."""
        if self._lines is None:
            self._lines = self.text.split("\n")
        return "\n".join(self._lines[first - 1 : last])

    def close(self, i: int) -> int:
        return match_close(self.toks, i)

    def opener(self, j: int) -> int:
        """Index of the opener closed by the bracket at ``j``, else -1."""
        if self._open is None:
            self._open = {}
            for i, t in enumerate(self.toks):
                if t.kind == "punct" and t.value in "([{":
                    c = match_close(self.toks, i)
                    if c >= 0:
                        self._open[c] = i
        return self._open.get(j, -1)

    # --- structure -----------------------------------------------------------------------

    def _top_level(self) -> list[int]:
        out: list[int] = []
        depth = 0
        for i, t in enumerate(self.toks):
            if t.kind == "punct":
                if t.value in "([{":
                    if depth == 0:
                        out.append(i)
                    depth += 1
                    continue
                if t.value in ")]}":
                    depth = max(0, depth - 1)
                    continue
            if depth == 0:
                out.append(i)
        return out

    def _bindings(self) -> dict[str, int]:
        """Top-level ``function NAME`` → index of ``function`` (or ``async``);
        ``const|let|var NAME = expr`` → index of ``expr``."""
        out: dict[str, int] = {}
        for i in self.top:
            t = self.toks[i]
            if t.kind != "id":
                continue
            if t.value == "function" and self.is_id(i + 1):
                start = i - 1 if self.is_id(i - 1, "async") else i
                out.setdefault(self.toks[i + 1].value, start)
            elif t.value in ("const", "let", "var") and self.is_id(i + 1):
                eq = self._assign_at(i + 2)
                if eq >= 0:
                    out.setdefault(self.toks[i + 1].value, eq + 1)
        return out

    def _assign_at(self, i: int) -> int:
        """Index of the ``=`` of a declaration whose name ends just before ``i`` (skipping a
        TypeScript annotation), else -1."""
        j = i
        while j < self.n:
            t = self.toks[j]
            if t.kind == "punct":
                if t.value == "=":
                    return j
                if t.value in ";,":
                    return -1
                if t.value in "([{":
                    c = self.close(j)
                    if c < 0:
                        return -1
                    j = c + 1
                    continue
                if t.value in ")]}":
                    return -1
            elif t.kind == "id" and t.value in ("const", "let", "var", "export", "function"):
                return -1
            j += 1
        return -1

    def _exports(self) -> list[_Export]:
        out: list[_Export] = []
        for i in self.top:
            if not self.is_id(i, "export"):
                continue
            line = self.toks[i].line
            nxt = self.tok(i + 1)
            if nxt is None:
                continue
            if nxt.kind == "id" and nxt.value == "default":
                out.append(_Export("default", line, i + 2))
            elif nxt.kind == "id" and nxt.value in ("async", "function"):
                j = i + 2 if nxt.value == "async" else i + 1
                if self.is_id(j, "function"):
                    k = j + 2 if self.is_punct(j + 1, "*") else j + 1
                    if self.is_id(k):
                        out.append(_Export(self.toks[k].value, line, i + 1))
            elif nxt.kind == "id" and nxt.value in ("const", "let", "var") and self.is_id(i + 2):
                eq = self._assign_at(i + 3)
                if eq >= 0:
                    out.append(_Export(self.toks[i + 2].value, line, eq + 1))
            elif nxt.kind == "punct" and nxt.value == "{":
                out.extend(self._export_list(i + 1))
        return out

    def _export_list(self, open_: int) -> list[_Export]:
        close = self.close(open_)
        if close < 0:
            return []
        source = None
        if self.is_id(close + 1, "from"):
            src = self.tok(close + 2)
            source = string_value(src) if src is not None else None
        out: list[_Export] = []
        for a, b in split_call(self.toks, open_):
            names = [t.value for t in self.toks[a:b] if t.kind == "id" and t.value != "type"]
            if not names:
                continue
            local = names[0]
            exported = names[2] if len(names) >= 3 and names[1] == "as" else local
            out.append(_Export(exported, self.toks[a].line, None, local=local, source=source))
        return out

    # --- functions -----------------------------------------------------------------------

    def params(self, open_: int) -> list[str | None]:
        out: list[str | None] = []
        for a, _b in split_call(self.toks, open_):
            j = a + 1 if self.is_punct(a, "...") else a
            out.append(self.toks[j].value if self.is_id(j) else None)
        return out

    def expr_end(self, s: int) -> int:
        """End (exclusive) of an expression starting at ``s``."""
        k = s
        while k < self.n:
            t = self.toks[k]
            if t.kind == "punct":
                if t.value in "([{":
                    c = self.close(k)
                    if c < 0:
                        return self.n
                    k = c + 1
                    continue
                if t.value in ";,)]}":
                    return k
            elif t.kind == "id" and t.value == "export" and k > s:
                return k
            k += 1
        return self.n

    def _after_return_type(self, j: int) -> int:
        """Index of the body ``{`` or ``=>`` that ends a TypeScript return-type annotation
        whose ``:`` is at ``j``, else -1.

        Inside the annotation ``<``/``>`` nest generics and bracket groups are jumped, so
        ``Promise<NextResponse<{ id: string }>>`` or ``() => void`` stay part of the type:
        a candidate counts only at angle depth 0 when the previous token cannot start a
        type operand (a ``:``, ``|``, ``&``, ``<``, ``,`` or a function type's ``=>``)."""
        depth = 0
        prev = ":"
        fn_params = False  # the last token closed a ``(…)`` group in operand position
        k = j + 1
        while k < self.n:
            t = self.toks[k]
            if t.kind == "punct":
                v = t.value
                if v == ";":
                    return -1
                operand = prev in _TYPE_OPERAND_START
                if depth == 0 and not operand and v == "{":
                    return k
                if v == "=>":
                    if depth == 0 and not operand and not fn_params:
                        return k
                    prev, fn_params, k = v, False, k + 1
                    continue
                if v in "([{":
                    c = self.close(k)
                    if c < 0:
                        return -1
                    prev, fn_params, k = self.toks[c].value, v == "(" and operand, c + 1
                    continue
                if v and set(v) == {">"}:
                    depth = max(0, depth - len(v))
                elif v == "<":
                    depth += 1
                elif v in ")]}":
                    return -1
                prev = v
            else:
                prev = t.value
            fn_params = False
            k += 1
        return -1

    def _block_after(self, j: int) -> int:
        """Index of the body ``{`` at or after ``j`` (just past a parameter list) before a
        ``;``, else -1; a return-type annotation is walked by ``_after_return_type``."""
        if self.is_punct(j, ":"):
            k = self._after_return_type(j)
            return k if self.is_punct(k, "{") else -1
        while j < self.n:
            t = self.toks[j]
            if t.kind == "punct":
                if t.value == "{":
                    return j
                if t.value == ";":
                    return -1
            j += 1
        return -1

    def _arrow_from(self, pclose: int) -> int:
        """Index of the ``=>`` after a parameter list closing at ``pclose``, else -1."""
        j = pclose + 1
        if self.is_punct(j, ":"):
            k = self._after_return_type(j)
            return k if self.is_punct(k, "=>") else -1
        while j < self.n:
            t = self.toks[j]
            if t.kind == "punct":
                if t.value == "=>":
                    return j
                if t.value in ";,{}=)":
                    return -1
            elif t.kind == "id" and t.value in ("export", "const", "function"):
                return -1
            j += 1
        return -1

    def _arrow_body(self, arrow: int) -> tuple[int, int]:
        if self.is_punct(arrow + 1, "{"):
            c = self.close(arrow + 1)
            return (arrow + 2, c if c >= 0 else self.n)
        return (arrow + 1, self.expr_end(arrow + 1))

    def fn_at(self, i: int | None, hops: int = 0) -> _Fn | None:
        """The function an expression starting at ``i`` evaluates to: a function or arrow,
        a wrapper call around one (``withAuth(handler)``), or a top-level binding."""
        if i is None or hops > _BINDING_HOPS or self.tok(i) is None:
            return None
        j = i
        is_async = False
        if self.is_id(j, "async") and not self.is_punct(j + 1, "=>"):
            is_async = True
            j += 1
        t = self.toks[j]
        if t.kind == "id" and t.value == "function":
            k = j + 2 if self.is_punct(j + 1, "*") else j + 1
            name = None
            if self.is_id(k):
                name = self.toks[k].value
                k += 1
            while k < self.n and not self.is_punct(k, "(") and k - j < 16:
                k += 1  # a TypeScript type parameter list
            if not self.is_punct(k, "("):
                return None
            pclose = self.close(k)
            block = self._block_after(pclose + 1) if pclose >= 0 else -1
            if block < 0:
                return None
            c = self.close(block)
            body = (block + 1, c if c >= 0 else self.n)
            return _Fn(name, self.toks[j].line, self.params(k), body, is_async)
        if t.kind == "punct" and t.value == "(":
            pclose = self.close(j)
            arrow = self._arrow_from(pclose) if pclose >= 0 else -1
            if arrow < 0:
                return None
            return _Fn(None, t.line, self.params(j), self._arrow_body(arrow), is_async)
        if t.kind != "id" or t.value in ("new", "class", "await"):
            return None
        if self.is_punct(j + 1, "=>"):
            return _Fn(None, t.line, [t.value], self._arrow_body(j + 1), is_async)
        k = j
        parts = [t.value]
        while self.is_punct(k + 1, ".") and self.is_id(k + 2):
            parts.append(self.toks[k + 2].value)
            k += 2
        dotted = ".".join(parts)
        if self.is_punct(k + 1, "("):
            return self._wrapped(dotted, t.line, k + 1, hops)
        if len(parts) == 1 and dotted in self.bindings:
            return self.fn_at(self.bindings[dotted], hops + 1)
        return None

    def _wrapped(self, wrapper: str, line: int, open_: int, hops: int) -> _Fn:
        args = split_call(self.toks, open_)
        inner: _Fn | None = None
        for a, _b in args:
            inner = self.fn_at(a, hops + 1)
            if inner is not None:
                break
        if inner is None:
            c = self.close(open_)
            inner = _Fn(None, line, [], (open_ + 1, c if c >= 0 else open_ + 1))
        inner.wrappers.insert(0, (wrapper, line))
        return inner

    def resolve_export(self, ex: _Export) -> _Fn | None:
        if ex.source is not None:
            return None
        if ex.start is not None:
            return self.fn_at(ex.start)
        if ex.local is not None and ex.local in self.bindings:
            return self.fn_at(self.bindings[ex.local], 1)
        return None

    # --- calls ---------------------------------------------------------------------------

    def dotted_back(self, j: int) -> str:
        """The callee chain ending at identifier ``j``: ``cookies().set``,
        ``NextResponse.next().cookies.set``, ``(…).set`` when the receiver is a group."""
        parts = [self.toks[j].value]
        while j >= 2 and (self.is_punct(j - 1, ".") or self.is_punct(j - 1, "?.")):
            prev = self.toks[j - 2]
            if prev.kind == "id":
                parts.append(prev.value)
                j -= 2
                continue
            if prev.kind == "punct" and prev.value == ")":
                o = self.opener(j - 2)
                if o >= 1 and self.is_id(o - 1):
                    parts.append(self.toks[o - 1].value + "()")
                    j = o - 1
                    continue
                parts.append("()")
            break
        return ".".join(reversed(parts))

    def calls(self, a: int, b: int) -> list[tuple[str, int, int]]:
        """(dotted callee, line, index of ``(``) of every call in ``[a, b)``."""
        out: list[tuple[str, int, int]] = []
        for k in range(max(a, 1), b):
            t = self.toks[k]
            if t.kind != "punct" or t.value != "(":
                continue
            prev = self.toks[k - 1]
            if prev.kind != "id" or prev.value in _NOT_CALLEES or self.is_id(k - 2, "function"):
                continue
            out.append((self.dotted_back(k - 1), prev.line, k))
        return out


def _clean(dotted: str) -> list[str]:
    return [p.removesuffix("()") for p in dotted.split(".")]


def _final(dotted: str) -> str:
    return _clean(dotted)[-1]


def _is_explicit(dotted: str) -> bool:
    parts = _clean(dotted)
    if parts[-1] in EXPLICIT_CALLS or dotted == "auth":
        return True
    return parts[-2:] == ["auth", "getUser"]


def _is_limiter(dotted: str) -> bool:
    parts = _clean(dotted)
    final = parts[-1]
    if final in LIMITER_CALLS or tuple(parts[-2:]) in LIMITER_PAIRS:
        return True
    if final.lower() == "limit":
        # `.limit(` alone is usually a query builder (`select().limit(10)`); the receiver
        # must name a limiter (`ratelimit.limit`, `rateLimiter.limit`).
        return len(parts) >= 2 and limit_word(parts[-2])
    return limit_word(final)


def _is_signature_call(dotted: str) -> bool:
    parts = _clean(dotted)
    if parts[-1] in SIGNATURE_CALLS:
        return True
    return parts[-2:] in (["jwt", "decode"], ["jwt", "verify"], ["Webhook", "verify"])


def _local(rel: str, root: str) -> str:
    return rel if root in (".", "") else rel[len(root) + 1 :]


def _strip_ext(name: str) -> str:
    return name.rsplit(".", 1)[0] if "." in name else name


# --- handler facts ---------------------------------------------------------------------------


def _receivers(fn: _Fn) -> set[str]:
    out = {"req", "request"}
    if fn.params and fn.params[0]:
        out.add(fn.params[0])
    return out


def _call_evidence(f: _File, dotted: str, line: int, facts: _Facts, scope: str) -> None:
    marker = ".".join(_clean(dotted))
    final = _final(dotted)
    if _is_explicit(dotted):
        facts.auth.append(Evidence(marker, scope, "explicit", f.rel, line))
    elif auth_word(final):
        facts.auth.append(Evidence(marker, scope, "heuristic", f.rel, line))
    if _is_limiter(dotted):
        facts.limit.append(Evidence(marker, scope, "explicit", f.rel, line))


def _reads_password_destructure(f: _File, open_: int, close: int) -> bool:
    """``{ email, password } = await req.json()`` / ``= req.body``."""
    if not f.is_punct(close + 1, "="):
        return False
    keys = set()
    for a, _b in split_call(f.toks, open_):
        t = f.tok(a)
        if t is not None and t.kind == "id":
            keys.add(t.value)
    if not keys & PASSWORD_FIELDS:
        return False
    rhs = {t.value for t in f.toks[close + 2 : close + 8] if t.kind == "id"}
    return bool(rhs & {"body", "json", "formData"})


def _scan_body(f: _File, a: int, b: int, receivers: set[str], facts: _Facts) -> None:
    toks = f.toks
    for k in range(a, b):
        t = toks[k]
        if t.kind == "id":
            v = t.value
            if v in receivers and f.is_punct(k + 1, ".") and f.is_id(k + 2):
                prop = toks[k + 2].value
                call = f.is_punct(k + 3, "(")
                if prop == "body" or (prop == "json" and call):
                    facts.body.add("json")
                elif prop == "formData" and call:
                    facts.body.add("form")
                elif prop == "query":
                    facts.body.add("query")
                elif prop == "session" and f.is_punct(k + 3, ".") and f.is_id(k + 4):
                    if f.is_punct(k + 5, "="):
                        facts.markers.add("session_write")
                    elif toks[k + 4].value == "regenerate" and f.is_punct(k + 5, "("):
                        facts.markers.add("session_rotated")
            elif v == "searchParams":
                facts.body.add("query")
            elif v in SIGNATURE_IDS:
                facts.markers.add("webhook_signature")
            if (
                v == "body"
                and f.is_punct(k + 1, ".")
                and f.is_id(k + 2)
                and toks[k + 2].value in PASSWORD_FIELDS
            ):
                facts.markers.add("reads_password")
        elif t.kind in ("str", "tpl"):
            low = (t.value or t.head).lower()
            if any(h in low for h in SIGNATURE_HEADERS):
                facts.markers.add("webhook_signature")
            if (
                t.value in PASSWORD_FIELDS
                and f.is_punct(k - 1, "(")
                and f.is_id(k - 2, "get")
                and f.is_punct(k - 3, ".")
            ):
                facts.markers.add("reads_password")
        elif t.kind == "punct" and t.value == "{":
            c = f.close(k)
            if c > k and _reads_password_destructure(f, k, c):
                facts.markers.add("reads_password")


def _handler_facts(f: _File, fn: _Fn | None, *, follow: bool = True) -> _Facts:
    facts = _Facts()
    if fn is None:
        return facts
    for wrapper, line in fn.wrappers:
        _call_evidence(f, wrapper, line, facts, "route")
    if fn.name and auth_word(fn.name) and not facts.auth:
        facts.auth.append(Evidence(fn.name, "route", "heuristic", f.rel, fn.line))
    a, b = fn.body
    has_webhook = "Webhook" in f.ids
    for dotted, line, _open in f.calls(a, b):
        _call_evidence(f, dotted, line, facts, "route")
        if _is_signature_call(dotted) or (has_webhook and _final(dotted) == "verify"):
            facts.markers.add("webhook_signature")
        if is_login_call(".".join(_clean(dotted))):
            facts.login = True
    _scan_body(f, a, b, _receivers(fn), facts)
    if follow:
        # login_handler also counts a same-file function the handler calls (spec §5.4)
        for dotted, _line, _open in f.calls(a, b):
            if "." not in dotted and dotted in f.bindings and _logs_in(f, dotted, fn.body):
                facts.login = True
                break
    if "reads_password" in facts.markers:
        facts.login = True
    return facts


def _logs_in(f: _File, name: str, caller_body: tuple[int, int]) -> bool:
    """The same-file function bound to ``name`` reads a password or calls a login function
    (memoised per file, so many handlers calling one large helper stay linear)."""
    if name not in f.login_cache:
        callee = f.fn_at(f.bindings[name], 1)
        f.login_cache[name] = callee is not None and (
            callee.body != caller_body and _handler_facts(f, callee, follow=False).login
        )
    return f.login_cache[name]


# --- pages-router methods --------------------------------------------------------------------


def _method_lit(tok: Token | None) -> str | None:
    if tok is None:
        return None
    value = string_value(tok)
    if value is None:
        return None
    upper = value.upper()
    return upper if upper in ROUTE_METHODS else None


def _if_guard(f: _File, k: int, floor: int) -> bool:
    """True when token ``k`` sits in the condition of an ``if`` whose consequent returns or
    throws (``if (req.method !== 'POST') return …``)."""
    depth = 0
    j = k - 1
    stop = max(floor, k - _GUARD_LOOKBACK)
    while j >= stop:
        t = f.toks[j]
        if t.kind == "punct":
            if t.value == ")":
                depth += 1
            elif t.value == "(":
                if depth > 0:
                    depth -= 1
                elif f.is_id(j - 1, "if"):
                    c = f.close(j)
                    if c < 0:
                        return False
                    if f.is_id(c + 1, "return") or f.is_id(c + 1, "throw"):
                        return True
                    if f.is_punct(c + 1, "{"):
                        end = f.close(c + 1)
                        end = end if end >= 0 else f.n
                        return any(
                            t2.kind == "id" and t2.value in ("return", "throw")
                            for t2 in f.toks[c + 2 : end]
                        )
                    return False
            elif depth == 0 and t.value in ";{}":
                return False
        j -= 1
    return False


def _switch_methods(f: _File, k: int, listed: set[str]) -> bool:
    """Collect ``case 'X':`` of a ``switch (req.method)`` at ``k``; True when its
    ``default`` returns, throws or answers 405."""
    pclose = f.close(k + 1)
    if pclose < 0 or not f.is_punct(pclose + 1, "{"):
        return False
    end = f.close(pclose + 1)
    end = end if end >= 0 else f.n
    guarded = False
    j = pclose + 2
    in_default = False
    while j < end:
        t = f.toks[j]
        if t.kind == "punct" and t.value in "([{":
            c = f.close(j)
            if in_default and c > j:
                inner = f.toks[j + 1 : c]
                if any(
                    (x.kind == "id" and x.value in ("return", "throw"))
                    or (x.kind == "num" and x.value == "405")
                    for x in inner
                ):
                    guarded = True
            j = c + 1 if c > j else j + 1
            continue
        if t.kind == "id" and t.value == "case":
            in_default = False
            method = _method_lit(f.tok(j + 1))
            if method:
                listed.add(method)
        elif t.kind == "id" and t.value == "default" and f.is_punct(j + 1, ":"):
            in_default = True
        elif in_default and (
            (t.kind == "id" and t.value in ("return", "throw"))
            or (t.kind == "num" and t.value == "405")
        ):
            guarded = True
        j += 1
    return guarded


def _pages_methods(f: _File, fn: _Fn | None) -> list[str]:
    """§5.3.5: compared methods (METHODS order); plus ``*`` unless a ``switch`` default
    returns or an ``if (req.method !== 'X') return …`` guard precedes the rest; no
    comparison at all → ``["*"]``."""
    if fn is None:
        return ["*"]
    a, b = fn.body
    receivers = _receivers(fn)
    listed: set[str] = set()
    compared = guarded = False
    for k in range(a, b):
        t = f.toks[k]
        if t.kind != "id":
            continue
        if t.value == "switch" and f.is_punct(k + 1, "("):
            pclose = f.close(k + 1)
            inside = [x.value for x in f.toks[k + 2 : pclose]] if pclose > k else []
            if len(inside) == 3 and inside[0] in receivers and inside[1:] == [".", "method"]:
                compared = True
                guarded = _switch_methods(f, k, listed) or guarded
            continue
        if t.value not in receivers or not f.is_punct(k + 1, ".") or not f.is_id(k + 2, "method"):
            continue
        after, before = f.tok(k + 3), f.tok(k - 1)
        if after is not None and after.kind == "punct" and after.value in _COMPARE:
            method = _method_lit(f.tok(k + 4))
            op = after.value
        elif before is not None and before.kind == "punct" and before.value in _COMPARE:
            method = _method_lit(f.tok(k - 2))
            op = before.value
        else:
            method = op = None
            if (
                f.is_punct(k - 1, "(")
                and f.is_id(k - 2, "includes")
                and f.is_punct(k - 3, ".")
                and f.is_punct(k - 4, "]")
            ):
                o = f.opener(k - 4)
                found = [_method_lit(x) for x in f.toks[o + 1 : k - 4] if x.kind == "str"]
                if o >= 0 and any(found):
                    listed.update(m for m in found if m)
                    compared = True
                    if f.is_punct(o - 1, "!") and _if_guard(f, k, a):
                        guarded = True
            continue
        if method is None:
            continue
        listed.add(method)
        compared = True
        if op in _NEGATED and _if_guard(f, k, a):
            guarded = True
    if not compared:
        return ["*"]
    methods = [m for m in ROUTE_METHODS if m in listed]
    return methods if guarded else [*methods, "*"]


# --- middleware --------------------------------------------------------------------------------

MATCHER_MAX_ENTRIES = 32
MATCHER_MAX_CHARS = 256
_REJECT_CALLS = frozenset({"redirect", "rewrite"})
_REJECT_STATUS = frozenset({"401", "403"})
_LOGIC = frozenset({"?", "&&", "||", "??"})


def _sk() -> ModuleType:
    """The SvelteKit adapter's path-scope helpers (``scope_at`` and friends). Imported lazily:
    ``sveltekit`` imports this module at load time."""
    from app.analyzers.routes import sveltekit

    return sveltekit


@dataclass(frozen=True)
class _Scoped:
    """A middleware guard / limiter and the request paths it runs for inside the middleware
    body: every path, paths starting with each of ``prefixes``, or an unreadable scope."""

    evidence: Evidence
    prefixes: tuple[str, ...] = ()
    unknown: bool = False

    def covers(self, path: str) -> bool | None:
        if self.unknown:
            return None
        out: bool | None = True
        for prefix in self.prefixes:
            if path.startswith(prefix):
                continue
            head = _literal_head(path)
            if head is not None and prefix.startswith(head):
                out = None  # a parameter segment of the route may match the prefix
            else:
                return False
        return out


def _literal_head(path: str) -> str | None:
    """The text before a route path's first parameter (``:id``, ``*rest``), else None."""
    cut = [i for i in (path.find(":"), path.find("*")) if i >= 0]
    return path[: min(cut)] if cut else None


@dataclass
class _Middleware:
    guards: list[_Scoped] = field(default_factory=list)
    limiters: list[_Scoped] = field(default_factory=list)
    patterns: list[regex.Pattern] | None = None  # None: every route
    unknown: bool = False  # a matcher entry we cannot translate, or a matcher timeout

    def matched(self, path: str, counter: Counter) -> bool | None:
        """Whether ``config.matcher`` runs the middleware for ``path``; None when it cannot be
        evaluated. A timeout is sticky: every later route is unknown without retrying."""
        if self.unknown:
            return None
        if self.patterns is None:
            return True
        for rx in self.patterns:
            try:
                if rx.match(path, timeout=MATCHER_TIMEOUT_S) is not None:
                    return True
            except TimeoutError:
                counter["regex_timeouts"] += 1
                self.unknown = True
                return None
        return False

    def cover(
        self, path: str, counter: Counter
    ) -> tuple[list[Evidence], bool, list[Evidence], bool]:
        """(guards that run for ``path``, some guard's scope is unreadable, the same for
        limiters)."""
        if not self.guards and not self.limiters:
            return [], False, [], False
        matched = self.matched(path, counter)
        if matched is None:
            return [], bool(self.guards), [], bool(self.limiters)
        if not matched:
            return [], False, [], False
        return (*_hits(self.guards, path), *_hits(self.limiters, path))


def _hits(items: Sequence[_Scoped], path: str) -> tuple[list[Evidence], bool]:
    """(evidence of the items that run for ``path``, some item's scope is unreadable)."""
    hits: list[Evidence] = []
    unknown = False
    for item in items:
        covered = item.covers(path)
        if covered is None:
            unknown = True
        elif covered:
            hits.append(item.evidence)
    return hits, unknown


def _middleware_body(f: _File) -> tuple[int, int] | None:
    for ex in f.exports:
        if ex.name in ("middleware", "default") and ex.source is None:
            fn = f.resolve_export(ex)
            if fn is not None:
                return fn.body
    return None


def _path_dependent(f: _File, k: int, floor: int, ids: Set[str]) -> bool:
    """Forms the shared scope walk does not read: token ``k`` in the brace-less consequent of
    an ``if`` (or ``else``) on the request path, in a ternary / logical expression with an
    earlier operand on the path, or inside a ``switch`` on the path. A walk past ``_WALK_MAX``
    steps is path-dependent (unknown)."""
    sk = _sk()
    in_stmt = True
    saw_path = saw_logic = False
    budget = sk._WALK_MAX
    j = k - 1
    while j >= floor:
        budget -= 1
        if budget < 0:
            return True
        t = f.toks[j]
        if t.kind == "id" and in_stmt:
            if t.value in ids:
                saw_path = True
            elif t.value == "else" and (
                not f.is_punct(j - 1, "}") or sk._else_of_path_if(f, j, ids)
            ):
                return True  # a brace-less if/else, or the else of a branch on the path
        elif t.kind == "punct":
            v = t.value
            if v in ")]}":
                o = f.opener(j)
                if o < 0:
                    j -= 1
                    continue
                if in_stmt and v != "}":
                    cond = sk._if_cond(f, j) if v == ")" else -1
                    if cond >= 0:
                        if sk._mentions_path(f, cond + 1, j, ids):
                            return True  # the brace-less consequent of an if on the path
                    elif sk._mentions_path(f, o + 1, j, ids):
                        saw_path = True
                    budget -= j - o
                if v == "}":
                    in_stmt = False
                j = o - 1
                continue
            if v == ";":
                in_stmt = False
            elif v == "{":
                in_stmt = False
                c = j - 1
                o = f.opener(c) if f.is_punct(c, ")") else -1
                if o >= 1 and f.is_id(o - 1, "switch") and sk._mentions_path(f, o + 1, c, ids):
                    return True
            elif in_stmt and v in _LOGIC:
                saw_logic = True
        j -= 1
    return saw_path and saw_logic


def _path_scope(f: _File, k: int, floor: int, ceiling: int) -> ScopeAt:
    """The SvelteKit rule's scope of token ``k`` (``sveltekit.scope_at``), unknown as well for
    the forms ``_path_dependent`` reads."""
    sk = _sk()
    at = sk.scope_at(f, k, floor, ceiling)
    if not at.unknown:
        pl = sk.path_locals(f, floor, ceiling)  # cached: scope_at computed it
        if pl is None or _path_dependent(f, k, floor, pl.ids):
            at.unknown = True
    return at


def _wraps_callback(f: _File, open_: int, close: int) -> bool:
    """The call whose arguments are ``[open_ + 1, close)`` is handed a function."""
    return close > open_ and any(
        f.is_punct(i, "=>") or f.is_id(i, "function") for i in range(open_ + 1, close)
    )


def _rejection_at(f: _File, a: int, b: int) -> int:
    """Index of the first ``redirect(`` / ``rewrite(`` call or 401/403 status in ``[a, b)``."""
    for k in range(max(a, 0), min(b, f.n)):
        t = f.toks[k]
        if t.kind == "id" and t.value in _REJECT_CALLS and f.is_punct(k + 1, "("):
            return k
        if t.kind == "num" and t.value in _REJECT_STATUS:
            return k
    return -1


def _matcher_entries(f: _File) -> tuple[bool, list[str | None]]:
    """(``config.matcher`` present, its entries as literals; None for a non-literal)."""
    for ex in f.exports:
        if ex.name != "config" or ex.start is None or not f.is_punct(ex.start, "{"):
            continue
        for a, b in split_call(f.toks, ex.start):
            key = f.tok(a)
            if key is None or not f.is_punct(a + 1, ":"):
                continue
            if (key.value if key.kind in ("id", "str") else None) != "matcher":
                continue
            return True, _matcher_values(f, a + 2, b)
    return False, []


def _matcher_values(f: _File, a: int, b: int) -> list[str | None]:
    first = f.tok(a)
    if first is None:
        return [None]
    if b - a == 1:
        return [string_value(first)]
    if not f.is_punct(a, "[") or f.close(a) != b - 1:
        return [None]
    out: list[str | None] = []
    for x, y in split_call(f.toks, a):
        if y - x == 1:
            out.append(string_value(f.toks[x]))
        elif f.is_punct(x, "{") and f.close(x) == y - 1:
            out.append(_matcher_object(f, x))
        else:
            out.append(None)
    return out


def _matcher_object(f: _File, open_: int) -> str | None:
    """``{ source: '/p', … }``; ``has`` / ``missing`` conditions make it unreadable."""
    source = None
    for a, b in split_call(f.toks, open_):
        key = f.tok(a)
        if key is None or key.kind not in ("id", "str"):
            return None
        if key.value in ("has", "missing"):
            return None
        if key.value == "source" and f.is_punct(a + 1, ":") and b - a == 3:
            source = string_value(f.toks[a + 2])
    return source


def _middleware(files: dict[str, _File], root: str) -> tuple[_Middleware, str | None]:
    mw = _Middleware()
    rel = next(
        (r for r in sorted(files) if _local(r, root) in MIDDLEWARE_FILES),
        None,
    )
    if rel is None:
        return mw, None
    f = files[rel]
    mw.guards, mw.limiters = _middleware_items(f)
    for ex in f.exports:
        if ex.source == "next-auth/middleware" and ex.local == "default":
            ev = Evidence("next-auth/middleware", "middleware", "explicit", rel, ex.line)
            mw.guards.append(_Scoped(ev))
        elif ex.source is not None and ex.local == "auth" and ex.name in ("middleware", "default"):
            mw.guards.append(_Scoped(Evidence("auth", "middleware", "explicit", rel, ex.line)))
    present, entries = _matcher_entries(f)
    if present:
        translated = [
            matcher_regex(e) if e is not None and len(e) <= MATCHER_MAX_CHARS else None
            for e in entries[: MATCHER_MAX_ENTRIES + 1]
        ]
        if (
            not translated
            or len(entries) > MATCHER_MAX_ENTRIES
            or any(t is None for t in translated)
        ):
            mw.unknown = True
        else:
            try:
                mw.patterns = [regex.compile(t) for t in translated if t is not None]
            except regex.error:
                mw.unknown = True
    return mw, rel


def _middleware_items(f: _File) -> tuple[list[_Scoped], list[_Scoped]]:
    """(guards, limiters) of a middleware file, each scoped by the request-path conditions
    around its marker and, for a guard, around the rejection that follows it (the SvelteKit
    rule). A ``redirect(`` that is a guard's rejection is not a separate ``redirect:login``
    guard: the guard already carries its scope. At most ``MARKERS_PER_BODY`` of each are
    scoped; one more past the cap stands for the rest with an unknown scope."""
    sk = _sk()
    body = _middleware_body(f)
    guards: list[_Scoped] = []
    limiters: list[_Scoped] = []
    redirects: list[_Scoped] = []
    paired: set[int] = set()  # token indexes of the guards' rejections
    cap = sk.MARKERS_PER_BODY

    def bounds(k: int) -> tuple[int, int]:
        if body is not None and body[0] <= k < body[1]:
            return body
        return 0, f.n

    def keep(out: list[_Scoped], ev: Evidence, k: int, *, guard: bool) -> None:
        if len(out) > cap:
            return
        if len(out) == cap:
            out.append(_Scoped(ev, (), True))
            return
        floor, ceiling = bounds(k)
        at = _path_scope(f, k, floor, ceiling)
        prefixes, unknown = at.prefixes, at.unknown
        if guard:
            close = f.close(k + 1)
            last = close if close > k else k + 1
            if _wraps_callback(f, k + 1, close):
                # `auth((req) => { … })`: the callback decides, so its rejection scopes it
                r = _rejection_at(f, k + 2, close)
            else:
                r = _rejection_at(f, last + 1, min(last + sk.WINDOW, ceiling))
            if 0 <= r < sk.window_end(f, last, at):
                paired.add(r)
                rej = _path_scope(f, r, floor, ceiling)
                prefixes += tuple(p for p in rej.prefixes if p not in prefixes)
                unknown = unknown or rej.unknown
        out.append(_Scoped(ev, prefixes, unknown))

    for dotted, line, open_ in f.calls(0, f.n):
        facts = _Facts()
        _call_evidence(f, dotted, line, facts, "middleware")
        for ev in facts.auth:
            keep(guards, ev, open_ - 1, guard=True)
        for ev in facts.limit:
            keep(limiters, ev, open_ - 1, guard=False)
        if _final(dotted) == "redirect" and open_ - 1 not in paired:
            ev = Evidence("redirect:login", "middleware", "heuristic", f.rel, line)
            keep(redirects, ev, open_ - 1, guard=False)
    if redirects and _has_login_path(f):
        unscoped = [s for s in redirects if not s.prefixes and not s.unknown]
        if unscoped:
            guards.append(unscoped[0])
        else:
            seen: set[tuple[tuple[str, ...], bool]] = set()
            for s in redirects:
                if (s.prefixes, s.unknown) not in seen:
                    seen.add((s.prefixes, s.unknown))
                    guards.append(s)
    return guards, limiters


def _has_login_path(f: _File) -> bool:
    for t in f.toks:
        value = string_value(t)
        if value and value.startswith("/") and len(value) <= MAX_PATH:
            path = normalize_path(value, framework=FRAMEWORK)
            if "login" in classes_for(path, ["GET"]):
                return True
    return False


# --- sites ---------------------------------------------------------------------------------------


def _object_entries(f: _File, open_: int) -> dict[str, tuple[int, int]]:
    out: dict[str, tuple[int, int]] = {}
    for a, b in split_call(f.toks, open_):
        key = f.tok(a)
        if key is None or key.kind not in ("id", "str"):
            continue
        if f.is_punct(a + 1, ":"):
            out[key.value] = (a + 2, b)
        elif b - a == 1:
            out[key.value] = (a, a)  # shorthand: a non-literal value
    return out


def _missing_from_opts(f: _File, entries: dict[str, tuple[int, int]] | None) -> list[str]:
    """Flags absent or literally ``false`` in an options object (None: no options)."""
    missing: list[str] = []
    for flag, key in (("HttpOnly", "httpOnly"), ("Secure", "secure")):
        rng = None if entries is None else entries.get(key)
        if rng is None:
            missing.append(flag)
        elif rng[1] - rng[0] == 1 and f.is_id(rng[0], "false"):
            missing.append(flag)
    return missing


def _header_cookies(
    f: _File, a: int, b: int, line: int, counter: Counter, depth: int = 0
) -> list[tuple[int, str, list[str]]]:
    """(line, name, missing) for a ``Set-Cookie`` header value in ``[a, b)``; arrays nested
    deeper than ``_MAX_ARRAY_DEPTH`` are not read."""
    first = f.tok(a)
    if first is None:
        return []
    if f.is_punct(a, "[") and f.close(a) == b - 1:
        if depth >= _MAX_ARRAY_DEPTH:
            return []
        out = []
        for x, y in split_call(f.toks, a):
            out.extend(_header_cookies(f, x, y, f.toks[x].line, counter, depth + 1))
        return out
    if first.kind in ("str", "tpl") and b - a == 1:
        if first.kind == "tpl" and not first.value:
            head = first.head
            nxt = f.tok(a + 1)
            last = nxt.line if nxt is not None else first.line
            flags_text = head + "\n" + f.lines(first.line, last)
        else:
            head = flags_text = first.value
        if "=" not in head:
            return []
        name = head.split("=", 1)[0].strip()
        if not name:
            return []
        missing = [
            flag
            for flag, rx in (("HttpOnly", _HTTPONLY), ("Secure", _SECURE))
            if rx_search(rx, flags_text, counter) is None
        ]
        return [(first.line, name, missing)]
    if first.kind == "id":
        k = a
        while f.is_punct(k + 1, ".") and f.is_id(k + 2):
            k += 2
        if f.toks[k].value == "serialize" and f.is_punct(k + 1, "("):
            args = split_call(f.toks, k + 1)
            if len(args) >= 2 and args[0][1] - args[0][0] == 1:
                name = string_value(f.toks[args[0][0]])
                if name:
                    opts = _opts_entries(f, args[2] if len(args) >= 3 else None)
                    if opts is not False:
                        return [(first.line, name, _missing_from_opts(f, opts or None))]
    return []


def _opts_entries(
    f: _File, rng: tuple[int, int] | None
) -> dict[str, tuple[int, int]] | None | bool:
    """Options object entries; None when absent; False when not an object literal."""
    if rng is None:
        return None
    a, b = rng
    if f.is_punct(a, "{") and f.close(a) == b - 1:
        return _object_entries(f, a)
    return False


def _cookie_store_vars(f: _File) -> set[str]:
    """Names bound to ``cookies()`` / ``await cookies()``."""
    out: set[str] = set()
    for i, t in enumerate(f.toks):
        if t.kind == "id" and f.is_punct(i + 1, "="):
            j = i + 3 if f.is_id(i + 2, "await") else i + 2
            if f.is_id(j, "cookies") and f.is_punct(j + 1, "("):
                out.add(t.value)
    return out


def _cookie_sites(f: _File, counter: Counter) -> list[tuple[int, str, list[str]]]:
    out: list[tuple[int, str, list[str]]] = []
    stores = _cookie_store_vars(f)
    for dotted, line, open_ in f.calls(0, f.n):
        parts = _clean(dotted)
        final = parts[-1]
        args = split_call(f.toks, open_)
        if not args:
            continue
        a0, b0 = args[0]
        first = string_value(f.toks[a0]) if b0 - a0 == 1 else None
        if final in ("setHeader", "set", "append") and first and first.lower() == "set-cookie":
            if len(args) >= 2:
                out.extend(_header_cookies(f, args[1][0], args[1][1], line, counter))
            continue
        receiver = parts[:-1]
        group = dotted.split(".")[-2] if dotted.count(".") else ""
        cookie_set = final == "set" and (
            "cookies" in receiver
            or any(p in stores for p in receiver)
            or (group == "()" and _group_has_cookies(f, open_))
        )
        if not cookie_set:
            continue
        if first is not None:
            opts = _opts_entries(f, args[2] if len(args) >= 3 else None)
            if opts is not False:
                out.append((line, first, _missing_from_opts(f, opts or None)))
        elif len(args) == 1 and f.is_punct(a0, "{") and f.close(a0) == b0 - 1:
            entries = _object_entries(f, a0)
            rng = entries.get("name")
            name = string_value(f.toks[rng[0]]) if rng and rng[1] - rng[0] == 1 else None
            if name:
                out.append((line, name, _missing_from_opts(f, entries)))
    # `headers: { 'Set-Cookie': … }` in a Response init
    for i, t in enumerate(f.toks):
        if t.kind == "str" and t.value.lower() == "set-cookie" and f.is_punct(i + 1, ":"):
            end = f.expr_end(i + 2)
            out.extend(_header_cookies(f, i + 2, end, t.line, counter))
    return out


def _group_has_cookies(f: _File, open_: int) -> bool:
    """``(await cookies()).set(`` — the group before ``.set`` holds a ``cookies()`` call."""
    close = open_ - 3  # `)` `.` `set` `(`
    if not f.is_punct(close, ")"):
        return False
    o = f.opener(close)
    return o >= 0 and any(
        f.is_id(k, "cookies") and f.is_punct(k + 1, "(") for k in range(o + 1, close)
    )


def _limiter_import_line(f: _File) -> tuple[str, int] | None:
    for i, t in enumerate(f.toks):
        if t.kind != "str" or t.value not in LIMITER_LIBS:
            continue
        if (
            f.is_id(i - 1, "from")
            or f.is_id(i - 1, "import")
            or (f.is_punct(i - 1, "(") and (f.is_id(i - 2, "require") or f.is_id(i - 2, "import")))
        ):
            return t.value, t.line
    return None


# --- the adapter -------------------------------------------------------------------------------


def _route_files(rels: Sequence[str], root: str) -> tuple[list[tuple[str, str]], ...]:
    """(pages-router files, app-router route files) as (rel, route path)."""
    pages: list[tuple[str, str]] = []
    app: list[tuple[str, str]] = []
    for rel in rels:
        local = _local(rel, root)
        base = local.rsplit("/", 1)[-1]
        if base.lower().endswith(".d.ts"):
            continue
        if local.startswith(PAGES_DIRS):
            rest = local.split("pages/", 1)[1]
            segments = rest.split("/")
            segments[-1] = _strip_ext(segments[-1])
            pages.append((rel, convention_path(segments)))
        elif local.startswith(APP_DIRS) and base in ROUTE_FILES:
            rest = local.split("app/", 1)[1]
            segments = rest.split("/")[:-1]
            if any(s.startswith(("@", "_")) for s in segments):
                continue  # parallel-route slots and private folders are never routes
            app.append((rel, convention_path(segments)))
    return pages, app


def _action_scope(local: str) -> str:
    """The page path a server action's file sits under (what a matcher is compared with)."""
    for prefix in APP_DIRS:
        if local.startswith(prefix):
            return convention_path(local[len(prefix) :].split("/")[:-1])
    return "/"


def _server_actions(f: _File) -> list[tuple[str, int, _Fn]]:
    """(name, export line, function) of every exported async server action."""
    file_level = bool(f.toks) and f.toks[0].kind == "str" and f.toks[0].value == "use server"
    out: list[tuple[str, int, _Fn]] = []
    for ex in f.exports:
        if ex.source is not None or ex.name == "config":
            continue
        fn = f.resolve_export(ex)
        if fn is None or not fn.is_async or fn.wrappers:
            continue
        a, b = fn.body
        inner = a < b and f.toks[a].kind == "str" and f.toks[a].value == "use server"
        if file_level or inner:
            name = ex.name if ex.name != "default" else (fn.name or "default")
            out.append((name, ex.line, fn))
    return out


def adapt(root: AppRoot, corpus: Corpus, edge: Edge) -> AdapterResult:
    root_dir = root.root or "."
    app = App(
        id=app_id_for(FRAMEWORK, root_dir),
        framework=FRAMEWORK,
        root=root_dir,
        entry_file=root.entry_file,
        entry_line=root.entry_line,
    )
    rels = [rel for rel in corpus.under(root_dir) if rel in corpus.js]
    files = {rel: _File(rel, corpus.js[rel].tokens, corpus.texts.get(rel, "")) for rel in rels}
    mw, _mw_rel = _middleware(files, root_dir)
    app.guards = [g.evidence for g in mw.guards]
    app.limiters = [g.evidence for g in mw.limiters]
    counter = corpus.counter

    routes: list[Route] = []

    def add(
        *,
        f: _File,
        fn: _Fn | None,
        methods: list[str],
        path: str,
        scope_path: str,
        line: int,
        handler: str | None,
        kind: str = "route",
    ) -> Route:
        facts = _handler_facts(f, fn)
        guards, guards_unknown, limiters, limiters_unknown = mw.cover(scope_path, counter)
        auth = resolve_auth(facts.auth, [], guards, unknown=guards_unknown, edge=edge.auth)
        if not facts.limit and not limiters and limiters_unknown:
            limit = State("unknown")
        else:
            limit = resolve_limit(facts.limit, [], limiters, exempt=False, edge=edge.limit)
        route = make_route(
            app,
            kind=kind,
            methods=methods,
            path=path,
            path_status="resolved",
            handler=handler,
            file=f.rel,
            line=line,
            handler_line=fn.line if fn is not None else None,
            auth=auth,
            rate_limit=limit,
            csrf=State("unknown"),
            body=[b for b in ("json", "form", "multipart", "raw", "query") if b in facts.body],
            login_handler=facts.login,
            markers=facts.markers,
        )
        routes.append(route)
        return route

    pages, app_routes = _route_files(rels, root_dir)
    for rel, path in pages:
        f = files[rel]
        ex = next((e for e in f.exports if e.name == "default"), None)
        if ex is None:
            continue
        fn = f.resolve_export(ex)
        handler = (fn.name if fn is not None else None) or ex.local or "default"
        add(
            f=f,
            fn=fn,
            methods=_pages_methods(f, fn),
            path=path,
            scope_path=path,
            line=ex.line,
            handler=handler,
        )
    for rel, path in app_routes:
        f = files[rel]
        for ex in f.exports:
            if ex.name not in ROUTE_METHODS:
                continue
            add(
                f=f,
                fn=f.resolve_export(ex),
                methods=[ex.name],
                path=path,
                scope_path=path,
                line=ex.line,
                handler=ex.name,
            )
    for rel in rels:
        f = files[rel]
        for name, line, fn in _server_actions(f):
            route = add(
                f=f,
                fn=fn,
                methods=["POST"],
                path="/",
                scope_path=_action_scope(_local(rel, root_dir)),
                line=line,
                handler=name,
                kind="server_action",
            )
            route.path = strip_controls(f"action:{rel}#{name}", MAX_PATH)
            route.classes = classes_for(route.path, route.methods)

    sites: list[Site] = []
    limiter_libs: set[str] = set()
    for rel in rels:
        f = files[rel]
        found = _limiter_import_line(f)
        if found is not None and found[0] not in limiter_libs:
            limiter_libs.add(found[0])
            sites.append(
                Site("limiter_import", rel, found[1], app.id, FRAMEWORK, {"lib": found[0]})
            )
        for line, name, missing in _cookie_sites(f, counter):
            data = {"name": name, "missing": missing}
            sites.append(Site("set_cookie", rel, line, app.id, FRAMEWORK, data))
    return AdapterResult(app=app, routes=routes, sites=sites)
