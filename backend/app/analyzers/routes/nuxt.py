"""Nuxt adapter (spec §5.3.7, §5.2 Nuxt row): Nitro ``server/api/**`` and ``server/routes/**``
handlers, ``server/middleware/*`` as guards / limiters scoped by a literal
``event.path.startsWith`` prefix, and the ``nuxt.config.*`` ``modules`` list (``nuxt-security``,
``nuxt-rate-limit``, ``nuxt-csurf``).

Everything is read from ``jstok`` tokens through the Next.js adapter's token view; path scopes
and handler facts are shared with the SvelteKit adapter. Nothing is evaluated.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from app.analyzers.classify import PASSWORD_FIELDS
from app.analyzers.guards import auth_word, resolve_auth, resolve_limit
from app.analyzers.jstok import split_call, string_value
from app.analyzers.model import METHODS, App, Evidence, Route, Site, State, app_id_for
from app.analyzers.paths import convention_path
from app.analyzers.routes import AdapterResult, make_route
from app.analyzers.routes.nextjs import (
    _File,
    _final,
    _Fn,
    _header_cookies,
    _if_guard,
    _local,
    _method_lit,
    _missing_from_opts,
    _object_entries,
    _opts_entries,
    _receivers,
    _strip_ext,
    _switch_methods,
)
from app.analyzers.routes.sveltekit import (
    REJECT_STATUS,
    WALKS_PER_BODY,
    WINDOW,
    Scoped,
    cover,
    guard_scope,
    handler_facts,
    header_cookie_sites,
    limiter_calls,
    limiter_import,
    scope_at,
    window_end,
)

if TYPE_CHECKING:
    from collections import Counter

    from app.analyzers.corpus import Corpus
    from app.analyzers.detect import AppRoot
    from app.analyzers.guards import Edge

FRAMEWORK = "nuxt"
ROUTE_METHODS = tuple(m for m in METHODS if m != "*")
API_DIR = "server/api/"
ROUTES_DIR = "server/routes/"
MIDDLEWARE_DIR = "server/middleware/"
CONFIG_PREFIX = "nuxt.config."
LIMITER_LIBS = {"@upstash/ratelimit": "@upstash/ratelimit"}
LIMIT_MODULES = ("nuxt-security", "nuxt-rate-limit")
CSRF_MODULE = "nuxt-csurf"
# call → body kind (spec §5.3.7, plus the h3 validated / raw readers)
BODY_CALLS = {
    "readBody": "json",
    "readValidatedBody": "json",
    "readMultipartFormData": "multipart",
    "readFormData": "form",
    "readRawBody": "raw",
    "getQuery": "query",
    "getValidatedQuery": "query",
}
_BODY_READERS = frozenset({"readBody", "readValidatedBody", "readFormData"})
_COMPARE = frozenset({"===", "==", "!==", "!="})
_NEGATED = frozenset({"!==", "!="})
MARKERS_PER_BODY = 32


# --- auth markers --------------------------------------------------------------------------------


def _rejection_401(f: _File, a: int, b: int) -> int:
    """Index of the first ``createError({ statusCode: 401|403 })`` / ``createError(401)`` or
    ``setResponseStatus(event, 401|403)`` in ``[a, b)``, else -1."""
    for k in range(a, b):
        t = f.toks[k]
        if t.kind != "id" or t.value not in ("createError", "setResponseStatus"):
            continue
        if not f.is_punct(k + 1, "("):
            continue
        close = f.close(k + 1)
        end = close if close > k else min(b, k + 16)
        if any(x.kind == "num" and x.value in REJECT_STATUS for x in f.toks[k + 2 : end]):
            return k
    return -1


def _auth_markers(f: _File, fn: _Fn, scope: str) -> list[Scoped]:
    """§5.2 Nuxt markers in one function body: ``requireUserSession(``; ``getServerSession(``
    followed by a 401 (explicit); ``getUserSession(`` or ``getCookie(event, '<token-ish>')``
    followed by a 401 (heuristic)."""
    a, b = fn.body
    out: list[Scoped] = []
    walks = 0
    for dotted, line, open_ in f.calls(a, b):
        final = _final(dotted)
        if final not in ("requireUserSession", "getServerSession", "getUserSession", "getCookie"):
            continue
        if final in ("requireUserSession", "getServerSession"):
            strength = "explicit"
        elif final == "getUserSession":
            strength = "heuristic"
        else:
            args = split_call(f.toks, open_)
            name_tok = (
                f.toks[args[1][0]] if len(args) >= 2 and args[1][1] - args[1][0] == 1 else None
            )
            name = string_value(name_tok) if name_tok is not None else None
            if not name or not auth_word(name):
                continue
            strength = "heuristic"
        close = f.close(open_)
        after = close + 1 if close > open_ else open_ + 1
        if final != "requireUserSession" and _rejection_401(f, after, min(after + WINDOW, b)) < 0:
            continue  # cheap pre-check before the scope walk
        walks += 1
        if walks > WALKS_PER_BODY:
            break
        at = scope_at(f, open_ - 1, a, b)
        if final != "requireUserSession":
            r = _rejection_401(f, after, window_end(f, after, at))
            if r < 0:
                continue
            at = guard_scope(f, at, r, a, b)  # the rejection's own path condition counts too
        out.append(Scoped(Evidence(final, scope, strength, f.rel, line), at.prefixes, at.unknown))
        if len(out) >= MARKERS_PER_BODY:
            break
    return out


def _middleware(files: dict[str, _File], root: str) -> tuple[list[Scoped], list[Scoped]]:
    """Guards and limiters of every ``server/middleware/*`` file (Nitro runs each one for every
    request; a literal ``event.path.startsWith`` condition narrows it)."""
    guards: list[Scoped] = []
    limiters: list[Scoped] = []
    for rel in sorted(files):
        local = _local(rel, root)
        if not local.startswith(MIDDLEWARE_DIR) or "/" in local[len(MIDDLEWARE_DIR) :]:
            continue
        f = files[rel]
        ex = next((e for e in f.exports if e.name == "default" and e.source is None), None)
        fn = f.resolve_export(ex) if ex is not None else None
        if fn is None:
            continue
        guards.extend(_auth_markers(f, fn, "middleware"))
        limiters.extend(limiter_calls(f, fn, "middleware"))
    return guards, limiters


# --- nuxt.config ---------------------------------------------------------------------------------


@dataclass
class _Config:
    limiters: list[Evidence] = field(default_factory=list)
    csrf: State = field(default_factory=lambda: State("unknown"))


def _config_object(f: _File) -> int:
    """Token index of the ``{`` of ``export default defineNuxtConfig({ … })`` / ``{ … }``."""
    ex = next((e for e in f.exports if e.name == "default" and e.start is not None), None)
    if ex is None or ex.start is None:
        return -1
    k = ex.start
    if f.is_id(k) and f.is_punct(k + 1, "("):
        k += 2
    return k if f.is_punct(k, "{") else -1


def _false_entry(f: _File, entries: dict[str, tuple[int, int]], key: str) -> bool:
    rng = entries.get(key)
    return rng is not None and rng[1] - rng[0] == 1 and f.is_id(rng[0], "false")


def _nested(f: _File, entries: dict[str, tuple[int, int]], key: str) -> dict:
    rng = entries.get(key)
    if rng is None or not f.is_punct(rng[0], "{") or f.close(rng[0]) != rng[1] - 1:
        return {}
    return _object_entries(f, rng[0])


def _is_config(local: str) -> bool:
    return local.startswith(CONFIG_PREFIX) and "/" not in local


def _config(files: dict[str, _File], root: str) -> _Config:
    out = _Config()
    rel = next((r for r in sorted(files) if _is_config(_local(r, root))), None)
    if rel is None:
        return out
    f = files[rel]
    open_ = _config_object(f)
    if open_ < 0:
        return out
    top = _object_entries(f, open_)
    limiter_off = _false_entry(f, _nested(f, top, "security"), "rateLimiter")
    rng = top.get("modules")
    if rng is None or not f.is_punct(rng[0], "["):
        return out
    for a, b in split_call(f.toks, rng[0]):
        name_at = a
        options: dict[str, tuple[int, int]] = {}
        if f.is_punct(a, "["):  # ['module', { options }]
            parts = split_call(f.toks, a)
            if not parts:
                continue
            name_at = parts[0][0]
            if len(parts) >= 2 and f.is_punct(parts[1][0], "{"):
                options = _object_entries(f, parts[1][0])
        elif b - a != 1:
            continue
        tok = f.tok(name_at)
        name = string_value(tok) if tok is not None else None
        if name is None or tok is None:
            continue
        ev = Evidence(name, "config", "explicit", rel, tok.line)
        if name in LIMIT_MODULES:
            if name == "nuxt-security" and (limiter_off or _false_entry(f, options, "rateLimiter")):
                continue
            out.limiters.append(ev)
        elif name == CSRF_MODULE:
            out.csrf = State("protected", [ev])
    return out


# --- route files ---------------------------------------------------------------------------------


def _route_path(local: str) -> tuple[str, str | None] | None:
    """(route path, method from a ``name.<verb>.ts`` suffix) of a Nitro route file, else None."""
    if local.startswith(API_DIR):
        segments = ["api", *local[len(API_DIR) :].split("/")]
    elif local.startswith(ROUTES_DIR):
        segments = local[len(ROUTES_DIR) :].split("/")
    else:
        return None
    name = _strip_ext(segments[-1])
    method = None
    if "." in name:
        stem, suffix = name.rsplit(".", 1)
        if suffix.upper() in ROUTE_METHODS:
            name, method = stem, suffix.upper()
    segments[-1] = name
    return convention_path(segments), method


def _methods(f: _File, fn: _Fn | None) -> list[str]:
    """``assertMethod(event, 'X' | ['X', 'Y'])`` → those methods; comparisons of
    ``event.method`` / ``getMethod(event)`` (or ``isMethod(event, 'X')``) → the listed methods,
    plus ``*`` unless an ``if (… !== 'X') throw/return`` guard or a returning ``switch``
    default precedes the rest; else ``["*"]``."""
    if fn is None:
        return ["*"]
    a, b = fn.body
    receivers = _receivers(fn) | {"event"}
    asserted: set[str] = set()
    listed: set[str] = set()
    compared = guarded = False
    for k in range(a, b):
        t = f.toks[k]
        if t.kind != "id":
            continue
        if t.value in ("assertMethod", "isMethod") and f.is_punct(k + 1, "("):
            args = split_call(f.toks, k + 1)
            if len(args) >= 2:
                x, y = args[1]
                if f.is_punct(x, "["):
                    found = {_method_lit(f.toks[i]) for i in range(x + 1, y)}
                else:
                    found = {_method_lit(f.tok(x))} if y - x == 1 else set()
                found.discard(None)
                if t.value == "assertMethod":
                    asserted.update(m for m in found if m)
                else:
                    listed.update(m for m in found if m)
                    compared = compared or bool(found)
            continue
        if t.value == "switch" and f.is_punct(k + 1, "("):
            pclose = f.close(k + 1)
            if pclose > k and _is_method_read(f, k + 2, pclose, receivers):
                compared = True
                guarded = _switch_methods(f, k, listed) or guarded
            continue
        end = _method_read_end(f, k, receivers)
        if end < 0:
            continue
        after, before = f.tok(end), f.tok(k - 1)
        if after is not None and after.kind == "punct" and after.value in _COMPARE:
            method, op = _method_lit(f.tok(end + 1)), after.value
        elif before is not None and before.kind == "punct" and before.value in _COMPARE:
            method, op = _method_lit(f.tok(k - 2)), before.value
        else:
            continue
        if method is None:
            continue
        listed.add(method)
        compared = True
        if op in _NEGATED and _if_guard(f, k, a):
            guarded = True
    if asserted:
        return [m for m in ROUTE_METHODS if m in asserted]
    if not compared:
        return ["*"]
    methods = [m for m in ROUTE_METHODS if m in listed]
    return methods if guarded else [*methods, "*"]


def _method_read_end(f: _File, k: int, receivers: set[str]) -> int:
    """End (exclusive) of ``event.method`` or ``getMethod(…)`` starting at ``k``, else -1."""
    if f.toks[k].value in receivers and f.is_punct(k + 1, ".") and f.is_id(k + 2, "method"):
        return k + 3
    if f.toks[k].value == "getMethod" and f.is_punct(k + 1, "("):
        c = f.close(k + 1)
        return c + 1 if c > k else -1
    return -1


def _is_method_read(f: _File, a: int, b: int, receivers: set[str]) -> bool:
    return f.is_id(a) and _method_read_end(f, a, receivers) == b


def _reads_password(f: _File, a: int, b: int) -> bool:
    """``const { password } = await readBody(event)`` (a body reader the shared scan misses)."""
    for k in range(a, b):
        if not f.is_punct(k, "{"):
            continue
        c = f.close(k)
        if c < 0 or not f.is_punct(c + 1, "="):
            continue
        j = c + 3 if f.is_id(c + 2, "await") else c + 2
        if not (f.is_id(j) and f.toks[j].value in _BODY_READERS):
            continue
        keys = {f.toks[x].value for x, _y in split_call(f.toks, k) if f.is_id(x)}
        if keys & PASSWORD_FIELDS:
            return True
    return False


def _cookie_sites(f: _File, counter: Counter) -> list[tuple[int, str, list[str]]]:
    """``setCookie(event, name, value, opts)`` (h3 sets no flag by default), and
    ``setHeader`` / ``appendHeader(event, 'set-cookie', v)`` / header-object values."""
    out: list[tuple[int, str, list[str]]] = []
    for dotted, line, open_ in f.calls(0, f.n):
        final = _final(dotted)
        if final not in ("setCookie", "setHeader", "appendHeader"):
            continue
        args = split_call(f.toks, open_)
        if len(args) < 3 or args[1][1] - args[1][0] != 1:
            continue
        first = string_value(f.toks[args[1][0]])
        if not first:
            continue
        if final == "setCookie":
            opts = _opts_entries(f, args[3] if len(args) >= 4 else None)
            if opts is not False:
                out.append((line, first, _missing_from_opts(f, opts or None)))
        elif first.lower() == "set-cookie":
            out.extend(_header_cookies(f, args[2][0], args[2][1], line, counter))
    out.extend(header_cookie_sites(f, counter))
    return sorted(out, key=lambda s: s[0])


# --- the adapter ---------------------------------------------------------------------------------


def _route_files(rels: Sequence[str], root: str) -> list[tuple[str, str, str | None]]:
    out: list[tuple[str, str, str | None]] = []
    for rel in rels:
        local = _local(rel, root)
        if local.rsplit("/", 1)[-1].lower().endswith(".d.ts"):
            continue
        found = _route_path(local)
        if found is not None:
            out.append((rel, found[0], found[1]))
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
    guards, mw_limiters = _middleware(files, root_dir)
    config = _config(files, root_dir)
    limiters = [Scoped(ev) for ev in config.limiters] + mw_limiters
    app.guards = [g.evidence for g in guards]
    app.limiters = [lim.evidence for lim in limiters]
    app.csrf_global = config.csrf.state

    routes: list[Route] = []
    for rel, path, suffix_method in _route_files(rels, root_dir):
        f = files[rel]
        ex = next((e for e in f.exports if e.name == "default" and e.source is None), None)
        if ex is None:
            continue
        fn = f.resolve_export(ex)
        explicit = [s.evidence for s in _auth_markers(f, fn, "route")] if fn is not None else []
        facts = handler_facts(f, fn, explicit)
        if fn is not None:
            a, b = fn.body
            for dotted, _line, _open in f.calls(a, b):
                kind = BODY_CALLS.get(_final(dotted))
                if kind is not None:
                    facts.body.add(kind)
            if _reads_password(f, a, b):
                facts.markers.add("reads_password")
                facts.login = True
        guard_ev, guard_unknown = cover(guards, path)
        auth = resolve_auth(facts.auth, [], guard_ev, unknown=guard_unknown, edge=edge.auth)
        limit_ev, limit_unknown = cover(limiters, path)
        if not facts.limit and not limit_ev and limit_unknown:
            limit = State("unknown")
        else:
            limit = resolve_limit(facts.limit, [], limit_ev, exempt=False, edge=edge.limit)
        routes.append(
            make_route(
                app,
                methods=[suffix_method] if suffix_method else _methods(f, fn),
                path=path,
                path_status="resolved",
                handler="default",
                file=rel,
                line=ex.line,
                handler_line=fn.line if fn is not None else None,
                auth=auth,
                rate_limit=limit,
                csrf=State(config.csrf.state, list(config.csrf.evidence)),
                body=[k for k in ("json", "form", "multipart", "raw", "query") if k in facts.body],
                login_handler=facts.login,
                markers=facts.markers,
            )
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
    return AdapterResult(app=app, routes=routes, sites=sites)
