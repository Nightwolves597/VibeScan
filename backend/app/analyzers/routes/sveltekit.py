"""SvelteKit adapter (spec §5.3.6, §5.2 SvelteKit row): ``+server`` endpoints, ``+page.server``
form actions, the ``src/hooks.server`` ``handle`` as a guard / limiter scoped by a literal
``pathname.startsWith`` prefix, and ``svelte.config.*`` ``csrf.checkOrigin``.

Everything is read from ``jstok`` tokens through the Next.js adapter's token view
(``nextjs._File``): nothing is evaluated. The scope helpers here (``Scoped``, ``scope_at``,
``cover``) are shared with the Nuxt adapter, whose server middleware is scoped the same way.
"""

from __future__ import annotations

from collections.abc import Sequence, Set
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from app.analyzers.classify import is_login_call
from app.analyzers.guards import auth_word, resolve_auth, resolve_limit
from app.analyzers.jstok import split_call, string_value
from app.analyzers.model import METHODS, App, Evidence, Route, Site, State, app_id_for
from app.analyzers.paths import convention_path
from app.analyzers.routes import AdapterResult, make_route
from app.analyzers.routes.nextjs import (
    _clean,
    _Export,
    _Facts,
    _File,
    _final,
    _Fn,
    _header_cookies,
    _is_limiter,
    _is_signature_call,
    _local,
    _logs_in,
    _opts_entries,
    _receivers,
    _scan_body,
)

if TYPE_CHECKING:
    from collections import Counter

    from app.analyzers.corpus import Corpus
    from app.analyzers.detect import AppRoot
    from app.analyzers.guards import Edge

FRAMEWORK = "sveltekit"
ROUTE_METHODS = tuple(m for m in METHODS if m != "*")
ROUTES_DIR = "src/routes/"
SERVER_FILES = ("+server.js", "+server.ts")
PAGE_SERVER_FILES = ("+page.server.js", "+page.server.ts")
HOOKS_FILES = ("src/hooks.server.js", "src/hooks.server.ts")
CONFIG_PREFIX = "svelte.config."
# import source → the library name a ``limiter_import`` site reports
LIMITER_LIBS = {
    "sveltekit-rate-limiter": "sveltekit-rate-limiter",
    "sveltekit-rate-limiter/server": "sveltekit-rate-limiter",
    "@upstash/ratelimit": "@upstash/ratelimit",
}
LOCALS_PROPS = frozenset({"user", "session"})
LOCALS_CALLS = frozenset({"auth", "getSession"})
REJECT_STATUS = frozenset({"401", "403"})

# identifiers in an ``if`` condition that make it depend on the request path
PATH_IDS = frozenset({"pathname", "path", "url", "route", "getRequestURL", "getRequestPath"})
_PREFIX_RECEIVERS = frozenset({"pathname", "path"})
_EXITS = frozenset({"return", "throw", "redirect", "error"})
WINDOW = 120  # tokens after a marker in which its rejection must follow
MARKERS_PER_BODY = 32
# marker scope walks per function body (each guard kept adds one walk from its rejection)
WALKS_PER_BODY = 2 * MARKERS_PER_BODY
_WALK_MAX = 4096


# --- guard scopes (shared with the Nuxt adapter) -------------------------------------------------


@dataclass(frozen=True)
class Scoped:
    """An app-level guard or limiter and the request paths it runs for: every path, the paths
    starting with each of ``prefixes``, or an unreadable scope (``unknown``)."""

    evidence: Evidence
    prefixes: tuple[str, ...] = ()
    unknown: bool = False

    def covers(self, path: str) -> bool | None:
        if self.unknown:
            return None
        return all(path.startswith(p) for p in self.prefixes)


def cover(items: Sequence[Scoped], path: str) -> tuple[list[Evidence], bool]:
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


# --- path-derived locals ---------------------------------------------------------------------


@dataclass(frozen=True)
class PathLocals:
    """The identifiers of one function body that stand for the request path: ``PATH_IDS`` plus
    the locals whose value derives from it (``ids``), and the ``const`` exact copies of a path
    (``const p = req.nextUrl.pathname``) a literal ``startsWith`` prefix may be read through
    (``receivers``)."""

    ids: frozenset[str] = PATH_IDS
    receivers: frozenset[str] = _PREFIX_RECEIVERS


BASE_LOCALS = PathLocals()
PATH_LOCALS_MAX = 64  # path-derived locals per body; past it every scope in the body is unknown
_PATTERN_MAX = 64  # tokens of a destructuring pattern on the left of an ``=``
_TYPE_BACK = 16  # tokens between ``const <name>:`` and the ``=`` of a TypeScript declaration
_DECLS = frozenset({"const", "let", "var"})
_COMPOUND = frozenset({"||", "&&", "??", "+", "-", "*", "/", "%", "**", "&", "|", "^"})
_NOT_ASSIGN = frozenset({"<", ">", "=", "!"})  # ``a <= b`` / ``a >= b`` tokenize as ``<`` ``=``
_BRANCHES = frozenset({"if", "while", "for", "switch"})
_STMT_IDS = frozenset(
    {"const", "let", "var", "if", "else", "return", "throw", "export", "import", "for"}
    | {"while", "do", "switch", "try", "case", "break", "continue"}
)
# a line break after / before these never ends a statement (``await\n x``)
_NO_END_IDS = frozenset({"await", "new", "typeof", "void", "delete", "in", "of", "instanceof"})
_NO_START_IDS = frozenset({"in", "of", "instanceof", "as"})


def path_locals(f: _File, floor: int, ceiling: int) -> PathLocals | None:
    """The path identifiers of the body ``[floor, ceiling)``, computed once per body; None when
    more than ``PATH_LOCALS_MAX`` locals derive from the path or the pass runs out of budget
    (every scope in the body is then unknown)."""
    key = (floor, ceiling)
    if key not in f.path_cache:
        f.path_cache[key] = _path_locals(f, floor, ceiling)
    return f.path_cache[key]  # type: ignore[return-value]


class _Overflow(Exception):
    pass


def _path_locals(f: _File, floor: int, ceiling: int) -> PathLocals | None:
    """One linear pass over the body in source order. The target of an assignment (``const`` /
    ``let`` / ``var`` declaration, destructuring, plain or compound ``=``) becomes a path local
    when its right-hand side reads a path identifier or an earlier path local, or when the
    assignment sits under a branch on one (``if (<path>) { needs = true }``, a brace-less
    consequent, the ``else`` of such an ``if``, a ``switch`` / loop on the path). Transitive in
    source order; bounded by ``PATH_LOCALS_MAX`` names and a token budget. A ``const`` / ``let``
    declared under such a branch is block-scoped, so the branch alone does not make it one."""
    ids = set(PATH_IDS)
    found: set[str] = set()
    exact: set[str] = set()
    inexact: set[str] = set()
    budget = 8 * max(ceiling - floor, 0) + 4096
    stack: list[bool] = []  # per open ``{``: assignments under it depend on the path
    open_tainted = -1  # index of a ``{`` that opens the consequent of a branch on the path
    tainted_until = -1  # end of a brace-less consequent of a branch on the path

    def charge(cost: int) -> None:
        nonlocal budget
        budget -= max(cost, 0)
        if budget < 0:
            raise _Overflow

    def reads(a: int, b: int) -> bool:
        charge(b - a)
        return any(t.kind == "id" and t.value in ids for t in f.toks[a:b])

    def add(name: str) -> None:
        if name in ids:
            return
        if len(found) >= PATH_LOCALS_MAX:
            raise _Overflow
        found.add(name)
        ids.add(name)

    def else_of_path_if(i: int) -> bool:
        if not f.is_id(i, "else") or not f.is_punct(i - 1, "}"):
            return False
        o = f.opener(i - 1)
        cond = _if_cond(f, o - 1) if o >= 1 else -1
        return cond >= 0 and reads(cond + 1, o - 1)

    try:
        for i in range(max(floor, 0), min(ceiling, f.n)):
            t = f.toks[i]
            if t.kind == "id":
                if t.value == "else" and not f.is_punct(i + 1, "{") and else_of_path_if(i):
                    end = _stmt_end(f, i + 1, ceiling)
                    charge(end - i)
                    tainted_until = max(tainted_until, end)
                continue
            if t.kind != "punct":
                continue
            v = t.value
            if v == "{":
                parent = stack[-1] if stack else False
                stack.append(parent or i == open_tainted or else_of_path_if(i - 1))
            elif v == "}":
                if stack:
                    stack.pop()
            elif v == ")":
                o = f.opener(i)
                if o >= 1 and f.is_id(o - 1) and f.toks[o - 1].value in _BRANCHES:
                    if reads(o + 1, i):
                        if f.is_punct(i + 1, "{"):
                            open_tainted = i + 1
                        else:
                            end = _stmt_end(f, i + 1, ceiling)
                            charge(end - i)
                            tainted_until = max(tainted_until, end)
            elif v == "=":
                prev = f.tok(i - 1)
                if prev is None or i - 1 < floor:
                    continue
                if prev.kind == "punct" and prev.value in _NOT_ASSIGN:
                    continue
                targets, decl, aliases = _targets(f, i, floor)
                for name in aliases:  # `const { pathname: p } = …`
                    add(name)
                if targets == []:
                    continue
                end = _stmt_end(f, i + 1, ceiling)
                charge(end - i)
                # a block-scoped declaration under a branch is only read inside that branch,
                # where the branch's own condition already scopes it
                under = decl in (None, "var") and (
                    (stack[-1] if stack else False) or i < tainted_until
                )
                if under or _mentions_path(f, i + 1, end, ids):
                    if targets is None:
                        raise _Overflow
                    for name in targets:
                        add(name)
                    if (
                        decl == "const"
                        and len(targets) == 1
                        and not under
                        and _exact_copy(f, i + 1, end, exact)
                    ):
                        exact.add(targets[0])
                    else:
                        inexact.update(targets)
                elif targets is not None:
                    inexact.update(targets)
    except _Overflow:
        return None
    return PathLocals(frozenset(ids), _PREFIX_RECEIVERS | frozenset(exact - inexact))


def _exact_copy(f: _File, a: int, b: int, exact: set[str]) -> bool:
    """``[a, b)`` is a member chain (identifiers and dots only) ending in ``pathname`` /
    ``path`` or in an earlier exact copy: the local holds the path itself."""
    if b - a < 1 or (b - a) % 2 == 0 or b - a > 2 * _TYPE_BACK:
        return False
    for k in range(a, b):
        if (k - a) % 2 == 0:
            if not f.is_id(k):
                return False
        elif not f.is_punct(k, "."):
            return False
    last = f.toks[b - 1].value
    return last in _PREFIX_RECEIVERS or (b - a == 1 and last in exact)


def _targets(f: _File, e: int, floor: int) -> tuple[list[str] | None, str | None, list[str]]:
    """(the local names the ``=`` at ``e`` writes, the declaring keyword or None, the names a
    destructuring pattern binds to a path key: ``{ pathname: p }``). A member target
    (``url.pathname = …``) writes no local; ``flags[i] = …`` writes ``flags``."""
    k = e - 1
    # `const <name>: <type> = …`
    i = k
    while i > floor + 1 and k - i < _TYPE_BACK:
        t = f.toks[i]
        if t.kind == "punct" and t.value in (";", "{", "}", "=", "=>", "(", ")"):
            break
        if t.kind == "punct" and t.value == ":" and f.is_id(i - 1):
            before = f.toks[i - 2]
            if before.kind == "id" and before.value in _DECLS:
                return [f.toks[i - 1].value], before.value, []
            break
        i -= 1
    t = f.toks[k]
    if t.kind == "punct" and t.value in _COMPOUND and k - 1 >= floor:
        k -= 1
        t = f.toks[k]
    if t.kind == "id":
        if f.is_punct(k - 1, ".") or f.is_punct(k - 1, "?."):
            return [], None, []
        decl = f.toks[k - 1].value if f.is_id(k - 1) and f.toks[k - 1].value in _DECLS else None
        return [t.value], decl, []
    if t.kind == "punct" and t.value in ("]", "}"):
        o = f.opener(k)
        if o < floor:
            return [], None, []
        if t.value == "]" and f.is_id(o - 1) and f.toks[o - 1].value not in _DECLS:
            if f.is_punct(o - 2, ".") or f.is_punct(o - 2, "?."):
                return [], None, []
            return [f.toks[o - 1].value], None, []
        if k - o > _PATTERN_MAX:
            return None, None, []  # too big to read: an overflow if it takes the path
        decl = f.toks[o - 1].value if f.is_id(o - 1) and f.toks[o - 1].value in _DECLS else None
        names = [x.value for x in f.toks[o + 1 : k] if x.kind == "id"]
        aliases = [
            f.toks[j + 2].value
            for j in range(o + 1, k - 2)
            if f.toks[j].kind in ("id", "str")
            and f.toks[j].value in PATH_IDS
            and f.is_punct(j + 1, ":")
            and f.is_id(j + 2)
        ]
        return names, decl, aliases
    return [], None, []


def _stmt_end(f: _File, s: int, ceiling: int) -> int:
    """End (exclusive) of the expression statement starting at ``s``: a ``;`` / ``,`` / closing
    bracket at its depth, a statement keyword, or a line break that ends it (automatic
    semicolon insertion). Bracket groups are jumped."""
    k = s
    end = min(ceiling, f.n)
    while k < end:
        t = f.toks[k]
        if k > s:
            if t.kind == "id" and t.value in _STMT_IDS:
                return k
            if _asi_break(f, k - 1, k):
                return k
        if t.kind == "punct":
            if t.value in "([{":
                c = f.close(k)
                if c < 0 or c >= end:
                    return end
                k = c + 1
                continue
            if t.value in (";", ",", ")", "]", "}"):
                return k
        k += 1
    return end


def _asi_break(f: _File, j: int, k: int) -> bool:
    a, b = f.toks[j], f.toks[k]
    if b.line <= a.line or b.kind not in ("id", "num", "str", "tpl"):
        return False
    if (b.kind == "id" and b.value in _NO_START_IDS) or (a.kind == "id" and a.value in _NO_END_IDS):
        return False
    return a.kind in ("id", "num", "str", "tpl", "regex") or a.value in (")", "]", "}")


def _mentions_path(f: _File, a: int, b: int, ids: Set[str] = PATH_IDS) -> bool:
    return any(t.kind == "id" and t.value in ids for t in f.toks[a:b])


def _prefix_literal(
    f: _File, a: int, b: int, receivers: frozenset[str] = _PREFIX_RECEIVERS
) -> str | None:
    """``<chain>.pathname.startsWith('<lit>')`` (or ``.path.``, or an exact ``const`` copy of
    the path) as the whole condition."""
    if b - a < 6 or not f.is_punct(b - 1, ")") or not f.is_punct(b - 3, "("):
        return None
    lit = f.tok(b - 2)
    value = string_value(lit) if lit is not None else None
    if value is None or not f.is_id(b - 4, "startsWith") or not f.is_punct(b - 5, "."):
        return None
    receiver = f.toks[b - 6].value if f.is_id(b - 6) else None
    if receiver not in _PREFIX_RECEIVERS and (receiver not in receivers or b - 6 != a):
        return None  # an exact copy is a bare local, never a member of something else
    k = a
    while k < b - 6:  # the receiver chain: identifiers, dots and call groups only
        t = f.toks[k]
        if t.kind == "id" or (t.kind == "punct" and t.value in (".", "?.")):
            k += 1
        elif t.kind == "punct" and t.value == "(":
            c = f.close(k)
            if c < 0 or c >= b - 6:
                return None
            k = c + 1
        else:
            return None
    return value


def _exits(f: _File, cclose: int) -> bool:
    """The consequent of the ``if`` whose condition closes at ``cclose`` returns, throws,
    redirects or answers an error."""
    nxt = f.tok(cclose + 1)
    if nxt is None:
        return False
    if nxt.kind == "punct" and nxt.value == "{":
        end = f.close(cclose + 1)
        end = end if end >= 0 else f.n
        return any(t.kind == "id" and t.value in _EXITS for t in f.toks[cclose + 2 : end])
    end = f.expr_end(cclose + 1)
    return any(t.kind == "id" and t.value in _EXITS for t in f.toks[cclose + 1 : end + 1])


def _if_cond(f: _File, close: int) -> int:
    """Opener of the ``if`` condition that closes at ``close``, else -1."""
    if not f.is_punct(close, ")"):
        return -1
    o = f.opener(close)
    return o if o >= 1 and f.is_id(o - 1, "if") else -1


def _else_of_path_if(f: _File, i: int, ids: Set[str] = PATH_IDS) -> bool:
    """Token ``i`` is the ``else`` of an ``if`` (with a braced consequent) whose condition
    reads the request path."""
    if not f.is_id(i, "else") or not f.is_punct(i - 1, "}"):
        return False
    o = f.opener(i - 1)
    cond = _if_cond(f, o - 1) if o >= 1 else -1
    return cond >= 0 and _mentions_path(f, cond + 1, o - 1, ids)


@dataclass
class ScopeAt:
    prefixes: tuple[str, ...] = ()
    unknown: bool = False
    block_end: int = -1  # close of the innermost enclosing ``{`` (-1: none above the floor)


def scope_at(f: _File, k: int, floor: int, ceiling: int) -> ScopeAt:
    """The path scope of token ``k`` inside a function body ``[floor, ceiling)``.

    An enclosing ``if (<chain>.pathname.startsWith('<lit>')) { … }`` adds a prefix; any other
    enclosing condition that reads the request path (``pathname``, ``url``, ``route`` …), an
    ``else`` of one, or an earlier sibling ``if`` on the path that exits (an early return for
    some paths) makes the scope unknown, as does a walk longer than ``_WALK_MAX`` steps.

    A local derived from the path (``path_locals``) reads the path too; an exact ``const`` copy
    of it can carry a literal prefix. Past ``PATH_LOCALS_MAX`` such locals the scope is
    unknown."""
    out = ScopeAt(block_end=ceiling)
    pl = path_locals(f, floor, ceiling)
    if pl is None:
        out.unknown = True
        pl = BASE_LOCALS
    ids = pl.ids
    prefixes: list[str] = []
    found_block = False
    j = k - 1
    steps = 0
    while j >= floor and steps < _WALK_MAX:
        steps += 1
        t = f.toks[j]
        if t.kind != "punct":
            j -= 1
            continue
        v = t.value
        if v in ")]}":
            o = f.opener(j)
            if o < 0:
                j -= 1
                continue
            cond = _if_cond(f, j)
            if cond >= 0 and _mentions_path(f, cond + 1, j, ids) and _exits(f, j):
                out.unknown = True  # an earlier `if (<path>) return …` exempts some paths
            j = o - 1
            continue
        if v == "(" and f.is_id(j - 1, "if"):
            c = f.close(j)
            if c > j and _mentions_path(f, j + 1, c, ids):
                out.unknown = True  # the marker's own condition depends on the path
        elif v == "{":
            if not found_block:
                found_block = True
                c = f.close(j)
                out.block_end = c if c >= 0 else ceiling
            cond = _if_cond(f, j - 1)
            if cond >= 0:
                lit = _prefix_literal(f, cond + 1, j - 1, pl.receivers)
                if lit is not None:
                    prefixes.append(lit)
                elif _mentions_path(f, cond + 1, j - 1, ids):
                    out.unknown = True
                if _else_of_path_if(f, cond - 2, ids):
                    out.unknown = True  # `else if (…)` after a branch on the path
                j = cond - 2  # past `if`
                continue
            if _else_of_path_if(f, j - 1, ids):
                out.unknown = True
        j -= 1
    if j >= floor:
        out.unknown = True  # the walk stopped at _WALK_MAX before the body start
    out.prefixes = tuple(prefixes)
    return out


def window_end(f: _File, k: int, scope: ScopeAt) -> int:
    return min(scope.block_end, k + WINDOW, f.n)


def guard_scope(f: _File, at: ScopeAt, r: int, floor: int, ceiling: int) -> ScopeAt:
    """The scope of a guard whose marker has scope ``at`` and whose rejection sits at token
    ``r``: a rejection under its own path condition (``if (<path> && !user) throw …``) makes it
    unknown, one inside a literal ``startsWith`` block adds that prefix."""
    rej = scope_at(f, r, floor, ceiling)
    extra = tuple(p for p in rej.prefixes if p not in at.prefixes)
    return ScopeAt(at.prefixes + extra, at.unknown or rej.unknown, at.block_end)


# --- markers -------------------------------------------------------------------------------------


def _rejection_at(f: _File, a: int, b: int) -> int:
    """Index of the first ``error(401|403 …``, ``fail(401|403 …`` (status as the first
    argument) or ``redirect(`` call in ``[a, b)``, else -1."""
    for k in range(a, b):
        t = f.toks[k]
        if t.kind != "id" or not f.is_punct(k + 1, "("):
            continue
        if t.value == "redirect":
            return k
        if t.value in ("error", "fail"):
            first = f.tok(k + 2)
            if first is not None and first.kind == "num" and first.value in REJECT_STATUS:
                return k
    return -1


def _locals_markers(f: _File, a: int, b: int) -> list[tuple[int, str, int]]:
    """(token index, marker, last token index) of ``locals.user`` / ``locals.session`` reads and
    ``locals.auth()`` / ``locals.getSession()`` calls in ``[a, b)``."""
    out: list[tuple[int, str, int]] = []
    for k in range(a, b):
        t = f.toks[k]
        if t.kind != "id" or t.value != "locals" or not f.is_id(k + 2):
            continue
        if not (f.is_punct(k + 1, ".") or f.is_punct(k + 1, "?.")):
            continue
        prop = f.toks[k + 2].value
        if prop in LOCALS_PROPS and not f.is_punct(k + 3, "="):
            out.append((k, f"locals.{prop}", k + 2))
        elif prop in LOCALS_CALLS and f.is_punct(k + 3, "("):
            c = f.close(k + 3)
            out.append((k, f"locals.{prop}", c if c > k else k + 3))
    return out


def locals_guards(f: _File, fn: _Fn, scope: str) -> list[Scoped]:
    """Auth guards of one function body: a ``locals`` marker followed by a rejection, with
    the path scope of both the marker and the rejection."""
    a, b = fn.body
    # rejection index -> the nearest marker before it (reads earlier in the window that share
    # the rejection are not separate guards)
    nearest: dict[int, tuple[int, str, int]] = {}
    for k, marker, last in _locals_markers(f, a, b):
        r = _rejection_at(f, last + 1, min(last + WINDOW, b))
        if r >= 0:
            nearest[r] = (k, marker, last)
    guards: list[Scoped] = []
    for r, (k, marker, last) in sorted(nearest.items())[:WALKS_PER_BODY]:
        at = scope_at(f, k, a, b)
        if r < window_end(f, last, at):
            at = guard_scope(f, at, r, a, b)
            ev = Evidence(marker, scope, "explicit", f.rel, f.toks[k].line)
            guards.append(Scoped(ev, at.prefixes, at.unknown))
            if len(guards) >= MARKERS_PER_BODY:
                break
    return guards


def limiter_calls(f: _File, fn: _Fn, scope: str) -> list[Scoped]:
    """Limiter calls (``limiter.check(``, ``isLimited(``, a ``limit_word`` callee …) of one
    function body, with their path scope."""
    a, b = fn.body
    out: list[Scoped] = []
    for dotted, line, open_ in f.calls(a, b):
        if _is_limiter(dotted):
            at = scope_at(f, open_ - 1, a, b)
            ev = Evidence(".".join(_clean(dotted)), scope, "explicit", f.rel, line)
            out.append(Scoped(ev, at.prefixes, at.unknown))
            if len(out) >= MARKERS_PER_BODY:
                break
    return out


# --- handler facts -------------------------------------------------------------------------------


def handler_facts(f: _File, fn: _Fn | None, explicit: list[Evidence]) -> _Facts:
    """Route-level facts: ``explicit`` auth evidence from the framework's own markers, then
    ``AUTH_WORD`` on wrapper, function and callee names (heuristic), limiter calls, body reads,
    route markers and the login-handler flag."""
    facts = _Facts()
    if fn is None:
        return facts
    facts.auth.extend(explicit)
    for wrapper, line in fn.wrappers:
        if auth_word(_final(wrapper)):
            facts.auth.append(Evidence(_final(wrapper), "route", "heuristic", f.rel, line))
    if fn.name and auth_word(fn.name):
        facts.auth.append(Evidence(fn.name, "route", "heuristic", f.rel, fn.line))
    a, b = fn.body
    has_webhook = "Webhook" in f.ids
    calls = f.calls(a, b)
    for dotted, line, _open in calls:
        marker = ".".join(_clean(dotted))
        if auth_word(_final(dotted)):
            facts.auth.append(Evidence(marker, "route", "heuristic", f.rel, line))
        if _is_limiter(dotted):
            facts.limit.append(Evidence(marker, "route", "explicit", f.rel, line))
        if _is_signature_call(dotted) or (has_webhook and _final(dotted) == "verify"):
            facts.markers.add("webhook_signature")
        if is_login_call(marker):
            facts.login = True
    _scan_body(f, a, b, _receivers(fn), facts)
    for dotted, _line, _open in calls:
        if "." not in dotted and dotted in f.bindings and _logs_in(f, dotted, fn.body):
            facts.login = True
            break
    if "reads_password" in facts.markers:
        facts.login = True
    return facts


def _explicit_locals(f: _File, fn: _Fn | None) -> list[Evidence]:
    return [] if fn is None else [g.evidence for g in locals_guards(f, fn, "route")]


def limiter_import(f: _File, libs: dict[str, str]) -> tuple[str, int] | None:
    """(library, line) of the first import / require of one of ``libs``."""
    for i, t in enumerate(f.toks):
        if t.kind != "str" or t.value not in libs:
            continue
        if (
            f.is_id(i - 1, "from")
            or f.is_id(i - 1, "import")
            or (f.is_punct(i - 1, "(") and (f.is_id(i - 2, "require") or f.is_id(i - 2, "import")))
        ):
            return libs[t.value], t.line
    return None


def header_cookie_sites(f: _File, counter: Counter) -> list[tuple[int, str, list[str]]]:
    """``Set-Cookie`` header values: ``headers.set/append('set-cookie', v)`` and
    ``'Set-Cookie': v`` keys of a headers object."""
    out: list[tuple[int, str, list[str]]] = []
    for dotted, line, open_ in f.calls(0, f.n):
        if _final(dotted) not in ("set", "append"):
            continue
        args = split_call(f.toks, open_)
        if len(args) >= 2 and args[0][1] - args[0][0] == 1:
            first = string_value(f.toks[args[0][0]])
            if first and first.lower() == "set-cookie":
                out.extend(_header_cookies(f, args[1][0], args[1][1], line, counter))
    for i, t in enumerate(f.toks):
        if t.kind == "str" and t.value.lower() == "set-cookie" and f.is_punct(i + 1, ":"):
            out.extend(_header_cookies(f, i + 2, f.expr_end(i + 2), t.line, counter))
    return out


def _cookie_sites(f: _File, counter: Counter) -> list[tuple[int, str, list[str]]]:
    """``cookies.set(name, value, opts)``: SvelteKit defaults ``httpOnly`` and ``secure`` to
    true, so a flag is missing only when the options set it to a literal ``false``."""
    out: list[tuple[int, str, list[str]]] = []
    for dotted, line, open_ in f.calls(0, f.n):
        parts = _clean(dotted)
        if parts[-1] != "set" or "cookies" not in parts[:-1]:
            continue
        args = split_call(f.toks, open_)
        if not args or args[0][1] - args[0][0] != 1:
            continue
        name = string_value(f.toks[args[0][0]])
        if not name:
            continue
        opts = _opts_entries(f, args[2] if len(args) >= 3 else None)
        if opts is False:
            continue
        missing = []
        for flag, key in (("HttpOnly", "httpOnly"), ("Secure", "secure")):
            rng = (opts or {}).get(key)
            if rng is not None and rng[1] - rng[0] == 1 and f.is_id(rng[0], "false"):
                missing.append(flag)
        out.append((line, name, missing))
    out.extend(header_cookie_sites(f, counter))
    return sorted(out, key=lambda s: s[0])


# --- files ---------------------------------------------------------------------------------------


def _route_dir(local: str) -> str | None:
    """The route path of a file under ``src/routes/``, else None."""
    if not local.startswith(ROUTES_DIR):
        return None
    return convention_path(local[len(ROUTES_DIR) :].split("/")[:-1])


def _import_map(f: _File) -> dict[str, tuple[str, str]]:
    """``{local name → (source, imported name)}`` of the file's top-level ``import { … }``
    lists, built once per file (the first binding of a name wins)."""
    out: dict[str, tuple[str, str]] = {}
    for i in f.top:
        if not f.is_id(i, "import") or not f.is_punct(i + 1, "{"):
            continue
        close = f.close(i + 1)
        if close < 0 or not f.is_id(close + 1, "from"):
            continue
        src_tok = f.tok(close + 2)
        source = string_value(src_tok) if src_tok is not None else None
        if not source:
            continue
        for a, b in split_call(f.toks, i + 1):
            ids = [t.value for t in f.toks[a:b] if t.kind == "id"]
            if not ids:
                continue
            local = ids[2] if len(ids) >= 3 and ids[1] == "as" else ids[0]
            out.setdefault(local, (source, ids[0]))
    return out


class _Imports:
    """One hop: ``import { name } from './x'`` / ``'$lib/x'`` → that file's exported function,
    with the importing file's bindings and each target's exports indexed once."""

    def __init__(self, files: dict[str, _File], f: _File, root: str) -> None:
        self.files = files
        self.f = f
        self.root = root
        self.bound = _import_map(f)
        self.exports: dict[str, dict[str, _Export]] = {}
        self.resolved: dict[str, tuple[_File, _Fn] | None] = {}

    def resolve(self, name: str) -> tuple[_File, _Fn] | None:
        if name not in self.resolved:
            self.resolved[name] = self._resolve(name)
        return self.resolved[name]

    def _resolve(self, name: str) -> tuple[_File, _Fn] | None:
        hit = self.bound.get(name)
        if hit is None:
            return None
        source, imported = hit
        target = _import_target(self.files, self.f.rel, source, self.root)
        if target is None:
            return None
        tf = self.files[target]
        by_name = self.exports.get(target)
        if by_name is None:
            by_name = {}
            for ex in tf.exports:
                by_name.setdefault(ex.name, ex)
            self.exports[target] = by_name
        ex = by_name.get(imported)
        fn = tf.resolve_export(ex) if ex is not None else None
        return (tf, fn) if fn is not None else None


def _import_target(files: dict[str, _File], rel: str, source: str, root: str) -> str | None:
    if source.startswith("$lib/"):
        base = (root + "/" if root not in (".", "") else "") + "src/lib/" + source[5:]
    elif source.startswith(("./", "../")):
        parts = rel.split("/")[:-1]
        for seg in source.split("/"):
            if seg == "..":
                if not parts:
                    return None
                parts.pop()
            elif seg not in (".", ""):
                parts.append(seg)
        base = "/".join(parts)
    else:
        return None
    for suffix in ("", ".ts", ".js", "/index.ts", "/index.js"):
        if base + suffix in files:
            return base + suffix
    return None


def _hooks(files: dict[str, _File], root: str) -> tuple[list[Scoped], list[Scoped]]:
    rel = next((r for r in sorted(files) if _local(r, root) in HOOKS_FILES), None)
    if rel is None:
        return [], []
    f = files[rel]
    ex = next((e for e in f.exports if e.name == "handle" and e.source is None), None)
    if ex is None:
        return [], []
    start = ex.start if ex.start is not None else f.bindings.get(ex.local or "")
    members: list[tuple[_File, _Fn]] = []
    if start is not None and f.is_id(start, "sequence") and f.is_punct(start + 1, "("):
        imports = _Imports(files, f, root)
        seen: set[tuple[str, tuple[int, int]]] = set()
        for a, _b in split_call(f.toks, start + 1):
            found: tuple[_File, _Fn] | None = None
            fn = f.fn_at(a)
            if fn is not None:
                found = (f, fn)
            elif f.is_id(a) and not f.is_punct(a + 1, "("):
                found = imports.resolve(f.toks[a].value)
            # a member named twice runs the same function: its guards are read once
            if found is not None and (found[0].rel, found[1].body) not in seen:
                seen.add((found[0].rel, found[1].body))
                members.append(found)
    else:
        fn = f.fn_at(start) if start is not None else None
        if fn is not None:
            members.append((f, fn))
    guards: list[Scoped] = []
    limiters: list[Scoped] = []
    for mf, fn in members:
        guards.extend(locals_guards(mf, fn, "middleware"))
        limiters.extend(limiter_calls(mf, fn, "middleware"))
    return guards, limiters


def _csrf(files: dict[str, _File], root: str) -> State:
    for rel in sorted(files):
        local = _local(rel, root)
        if not local.startswith(CONFIG_PREFIX) or "/" in local:
            continue
        f = files[rel]
        for i, t in enumerate(f.toks):
            if (
                t.kind in ("id", "str")
                and t.value == "checkOrigin"
                and f.is_punct(i + 1, ":")
                and f.is_id(i + 2, "false")
            ):
                return State(
                    "off", [Evidence("checkOrigin: false", "config", "explicit", rel, t.line)]
                )
    return State("protected")


def _actions(f: _File) -> list[tuple[str, int, _Fn | None]]:
    """(name, property line, function) of each entry of ``export const actions = { … }``."""
    ex = next((e for e in f.exports if e.name == "actions" and e.source is None), None)
    if ex is None:
        return []
    start = ex.start if ex.start is not None else f.bindings.get(ex.local or "")
    if start is None or not f.is_punct(start, "{"):
        return []
    out: list[tuple[str, int, _Fn | None]] = []
    for a, b in split_call(f.toks, start):
        k = a + 1 if f.is_id(a, "async") and f.is_punct(a + 2, "(") else a
        key = f.tok(k)
        if key is None or key.kind not in ("id", "str"):
            continue
        if f.is_punct(k + 1, "("):  # method shorthand `async name(event) { … }`
            out.append((key.value, key.line, _method(f, k + 1, k > a)))
        elif f.is_punct(k + 1, ":"):
            out.append((key.value, key.line, f.fn_at(k + 2)))
        elif b - a == 1 and key.kind == "id":  # shorthand `{ name }`
            start_fn = f.bindings.get(key.value)
            out.append((key.value, key.line, f.fn_at(start_fn, 1) if start_fn else None))
    return out


def _method(f: _File, paren: int, is_async: bool) -> _Fn | None:
    pclose = f.close(paren)
    block = f._block_after(pclose + 1) if pclose >= 0 else -1
    if block < 0:
        return None
    c = f.close(block)
    body = (block + 1, c if c >= 0 else f.n)
    return _Fn(None, f.toks[paren].line, f.params(paren), body, is_async)


@dataclass
class _Ctx:
    app: App
    edge: Edge
    guards: list[Scoped]
    limiters: list[Scoped]
    routes: list[Route] = field(default_factory=list)

    def add(
        self,
        *,
        f: _File,
        fn: _Fn | None,
        kind: str,
        methods: list[str],
        path: str,
        scope_path: str,
        line: int,
        handler: str,
        csrf: State,
    ) -> None:
        facts = handler_facts(f, fn, _explicit_locals(f, fn))
        guard_ev, guard_unknown = cover(self.guards, scope_path)
        auth = resolve_auth(facts.auth, [], guard_ev, unknown=guard_unknown, edge=self.edge.auth)
        limit_ev, limit_unknown = cover(self.limiters, scope_path)
        if not facts.limit and not limit_ev and limit_unknown:
            limit = State("unknown")
        else:
            limit = resolve_limit(facts.limit, [], limit_ev, exempt=False, edge=self.edge.limit)
        self.routes.append(
            make_route(
                self.app,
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
                csrf=csrf,
                body=[b for b in ("json", "form", "multipart", "raw", "query") if b in facts.body],
                login_handler=facts.login,
                markers=facts.markers,
            )
        )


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
    guards, limiters = _hooks(files, root_dir)
    app.guards = [g.evidence for g in guards]
    app.limiters = [lim.evidence for lim in limiters]
    csrf = _csrf(files, root_dir)
    app.csrf_global = csrf.state
    ctx = _Ctx(app, edge, guards, limiters)

    for rel in rels:
        local = _local(rel, root_dir)
        base = local.rsplit("/", 1)[-1]
        path = _route_dir(local)
        if path is None:
            continue
        f = files[rel]
        if base in SERVER_FILES:
            for ex in f.exports:
                if ex.source is not None:
                    continue
                if ex.name in ROUTE_METHODS:
                    methods = [ex.name]
                elif ex.name == "fallback":
                    methods = ["*"]
                else:
                    continue
                ctx.add(
                    f=f,
                    fn=f.resolve_export(ex),
                    kind="route",
                    methods=methods,
                    path=path,
                    scope_path=path,
                    line=ex.line,
                    handler=ex.name,
                    csrf=State("unknown"),
                )
        elif base in PAGE_SERVER_FILES:
            for name, line, fn in _actions(f):
                ctx.add(
                    f=f,
                    fn=fn,
                    kind="form_action",
                    methods=["POST"],
                    path=path if name == "default" else f"{path}?/{name}",
                    scope_path=path,
                    line=line,
                    handler=name,
                    csrf=State(csrf.state, list(csrf.evidence)),
                )

    sites: list[Site] = []
    seen_libs: set[str] = set()
    for rel in rels:
        f = files[rel]
        found = limiter_import(f, LIMITER_LIBS)
        if found is not None and found[0] not in seen_libs:
            seen_libs.add(found[0])
            sites.append(
                Site("limiter_import", rel, found[1], app.id, FRAMEWORK, {"lib": found[0]})
            )
        for line, name, missing in _cookie_sites(f, corpus.counter):
            data = {"name": name, "missing": missing}
            sites.append(Site("set_cookie", rel, line, app.id, FRAMEWORK, data))
    return AdapterResult(app=app, routes=ctx.routes, sites=sites)
