from app.analyzers.corpus import Corpus
from app.analyzers.detect import AppRoot
from app.analyzers.guards import Edge
from app.analyzers.routes.express import adapt

SERVER = """const express = require('express');
const rateLimit = require('express-rate-limit');
const session = require('express-session');
const users = require('./routes/users');
const authRoutes = require('./routes/auth');
const app = express();
const loginLimiter = rateLimit({ windowMs: 60000, max: 5 });

app.use(express.json({ limit: '1mb' }));
app.use(session({ secret: 's', cookie: { secure: false } }));
app.post('/login', loginLimiter, function (req, res) { bcrypt.compare(req.body.password, h); });
app.use('/auth', authRoutes);
app.use('/api/v1', require('./routes/legacy'));
app.use(requireAuth);
app.use('/api/v1/users', users);
app.route('/items').get(list).post(create);
app.listen(3000, '0.0.0.0');
"""
FILES = {
    "ex/server.js": SERVER,
    "ex/routes/users.js": "const router = require('express').Router();\nconst admin = require('./admin');\n"
    "router.get('/:id', (req, res) => res.json({}));\nrouter.use('/admin', admin);\nmodule.exports = router;\n",
    "ex/routes/admin.js": "const express = require('express');\nconst r = express.Router();\n"
    "r.get('/stats', (req, res) => res.json({}));\nmodule.exports = r;\n",
    "ex/routes/legacy.js": "const { Router } = require('express');\nconst legacy = Router();\n"
    "legacy.delete('/notes/:id', function (req, res) { res.sendStatus(204); });\nmodule.exports = legacy;\n",
    "ex/routes/auth.js": "const router = require('express').Router();\n"
    "router.post('/whoami', (req, res) => res.json(req.user));\nmodule.exports = router;\n",
    "ex/routes/orphan.js": "const r = require('express').Router();\nr.post('/x', h);\nmodule.exports = r;\n",
}


def run(files):
    return adapt(AppRoot("express", "ex", "ex/server.js", 6), Corpus.from_texts(files), Edge())


def test_prefixed_nested_mounts_and_guard_order():
    res = run(FILES)
    got = sorted(
        (r.file, r.line, r.methods, r.path, r.path_status, r.auth.state, r.rate_limit.state)
        for r in res.routes
    )
    assert got == [
        (
            "ex/routes/admin.js",
            3,
            ["GET"],
            "/api/v1/users/admin/stats",
            "resolved",
            "global",
            "none",
        ),
        ("ex/routes/auth.js", 2, ["POST"], "/auth/whoami", "resolved", "none", "none"),
        ("ex/routes/legacy.js", 3, ["DELETE"], "/api/v1/notes/:id", "resolved", "none", "none"),
        ("ex/routes/orphan.js", 2, ["POST"], "/x", "unmounted", "none", "none"),
        ("ex/routes/users.js", 3, ["GET"], "/api/v1/users/:id", "resolved", "global", "none"),
        ("ex/server.js", 11, ["POST"], "/login", "resolved", "none", "route"),
        ("ex/server.js", 16, ["GET"], "/items", "resolved", "global", "none"),
        ("ex/server.js", 16, ["POST"], "/items", "resolved", "global", "none"),
    ]
    login = next(r for r in res.routes if r.path == "/login")
    assert login.login_handler and "reads_password" in login.markers
    assert (login.body, login.body_limit) == (["json"], "1mb")
    assert next(r for r in res.routes if r.path == "/api/v1/notes/:id").confidence == "medium"
    assert sorted((s.kind, s.line) for s in res.sites) == [
        ("bind_all", 17),
        ("cookie_config", 10),
        ("limiter_import", 2),
    ]


def test_inline_guard_counts_but_cors_middleware_does_not():
    head = "const express = require('express');\nconst app = express();\n"
    guard = (
        head + "app.use(function (req, res, next) {\n"
        "  if (!req.session.user) return res.status(401).end();\n  next();\n});\napp.delete('/a/:id', h);\n"
    )
    cors = (
        head + "app.use(function (req, res, next) {\n"
        "  res.header('Access-Control-Allow-Origin', '*');\n  res.header('Access-Control-Allow-Credentials', 'true');\n"
        "  next();\n});\napp.delete('/a/:id', h);\n"
    )
    assert [r.auth.state for r in run({"ex/server.js": guard}).routes] == ["global"]
    res = run({"ex/server.js": cors})
    assert [r.auth.state for r in res.routes] == ["none"]
    assert [(s.kind, s.line, s.data) for s in res.sites] == [
        ("cors", 4, {"mode": "star", "credentials": True})
    ]


def test_sample_style_sites():
    src = (
        "const express = require('express');\nconst app = express();\n"
        "app.use(cors({ origin: '*', credentials: true }));\n"
        "app.use(cookieSession({ name: 'session', keys: ['k'] }));\n"
        "app.get('/t', (req, res) => { res.cookie('token', t, { httpOnly: false, secure: false }); });\n"
        "app.use('/files', serveIndex('public'));\n"
    )
    sites = {(s.kind, s.line): s.data for s in run({"ex/server.js": src}).sites}
    assert sites == {
        ("cors", 3): {"mode": "star", "credentials": True},
        ("cookie_config", 4): {
            "lib": "cookie-session",
            "dev": False,
            "settings": [
                {"setting": "secure", "value": None, "expected": True, "line": 4, "explicit": False}
            ],
        },
        ("set_cookie", 5): {"name": "token", "missing": ["HttpOnly", "Secure"]},
        ("static", 6): {"mount": "/files", "reason": "serve_index"},
    }


HEAD = "const express = require('express');\nconst app = express();\n"


def one(src, **files):
    return run(
        {
            "ex/server.js": src,
            **{k.replace("__", "/").replace("_js", ".js"): v for k, v in files.items()},
        }
    )


def test_esm_typescript_routers_and_named_exports():
    files = {
        "ex/server.ts": "import express, { Request } from 'express';\nimport api from './api';\n"
        "import { admin } from './admin';\nconst app: express.Express = express();\n"
        "app.use('/api', api);\napp.use('/admin', admin);\n",
        "ex/api/index.ts": "import { Router } from 'express';\nconst router: Router = Router();\n"
        "router.get('/items', async (req: Request, res) => { res.json([]); });\n"
        "export default router;\n",
        "ex/admin.ts": "import express from 'express';\nexport const admin = express.Router();\n"
        "admin.all('/panel', handler);\n",
    }
    got = sorted(
        (r.file, r.methods, r.path, r.path_status, r.confidence) for r in run(files).routes
    )
    assert got == [
        ("ex/admin.ts", ["*"], "/admin/panel", "resolved", "medium"),
        ("ex/api/index.ts", ["GET"], "/api/items", "resolved", "medium"),
    ]


def test_unreadable_mounts_and_paths():
    src = HEAD + (
        "const missing = require('./missing');\nconst r = express.Router();\n"
        "r.get('/x', h);\napp.use(PREFIX, r);\napp.use(missing);\napp.post('/y', h);\n"
        "app.get(['/a', '/b'], h);\napp.get(/^\\/re$/, h);\n"
    )
    got = sorted((r.path_status, r.path, r.auth.state) for r in one(src).routes)
    assert got == [
        ("pattern", "/^\\/re$", "unknown"),
        ("prefix_unknown", "…/x", "none"),
        ("resolved", "/a", "unknown"),
        ("resolved", "/b", "unknown"),
        ("resolved", "/y", "unknown"),
    ]


def test_scoped_use_guard_and_router_level_limiter():
    src = HEAD + (
        "const rateLimit = require('express-rate-limit');\nconst api = express.Router();\n"
        "api.use(rateLimit({ max: 10 }));\napi.post('/orders', h);\n"
        "app.use('/api', passport.authenticate('jwt', { session: false }));\n"
        "app.use('/api', api);\napp.post('/open', h);\n"
    )
    got = {
        r.path: (r.auth.state, r.rate_limit.state, r.csrf.state, sorted(r.markers))
        for r in one(src).routes
    }
    assert got == {
        "/api/orders": ("global", "router", "not_needed", []),
        "/open": ("none", "none", "unknown", ["limiter_unapplied"]),
    }


def test_chain_members_body_csrf_and_markers():
    src = HEAD + (
        "const csrf = require('csurf');\nconst multer = require('multer');\nconst upload = multer();\n"
        "app.use(express.urlencoded({ extended: true, limit: 2048 }));\n"
        "app.post('/login', passport.authenticate('local'), csrf(), (req, res) => {\n"
        "  req.session.userId = 1;\n  res.end();\n});\n"
        "app.post('/swap', (req, res) => { req.session.regenerate(() => {}); req.session.uid = 2; });\n"
        "app.post('/avatar', upload.single('f'), ensureLoggedIn(), h);\n"
        "app.post('/hooks/stripe', (req, res) => { stripe.webhooks.constructEvent(req.body, s, k); });\n"
        "app.get('/me', (req, res) => { if (!req.user) return res.status(401).end(); res.json(req.user); });\n"
    )
    by = {r.path: r for r in one(src).routes}
    login = by["/login"]
    assert login.login_handler and login.auth.state == "none" and login.csrf.state == "protected"
    assert login.markers == {"session_write"} and login.body == []
    assert by["/swap"].markers == {"session_write", "session_rotated"}
    assert (by["/avatar"].auth.state, by["/avatar"].body) == ("explicit", ["multipart"])
    assert by["/hooks/stripe"].markers == {"webhook_signature"}
    assert (by["/hooks/stripe"].body, by["/hooks/stripe"].body_limit) == (["form"], "2048")
    assert [e.marker for e in by["/me"].auth.evidence] == ["req.user"] and by[
        "/me"
    ].auth.state == "heuristic"


def test_session_cors_header_and_static_variants():
    src = HEAD + (
        "const ONE_YEAR = 1000 * 60 * 60 * 24 * 365;\n"
        "app.use(session({ secret: 's', cookie: { secure: true, sameSite: 'none', maxAge: ONE_YEAR } }));\n"
        "app.use(cors({ origin: (origin, cb) => cb(null, true), credentials: true }));\n"
        "app.use(cors({ origin: ['https://a.example'] }));\n"
        "app.use((req, res, next) => {\n  res.setHeader('Access-Control-Allow-Origin', req.headers.origin);\n"
        "  next();\n});\n"
        "app.use('/pub', express.static('public', { dotfiles: 'allow' }));\n"
        "app.get('/c', (req, res) => { res.cookie('theme', 'dark', { httpOnly: true, secure: true }); });\n"
        "app.listen({ port: 80, host: '::' });\n"
    )
    sites = sorted((s.kind, s.line, tuple(sorted(s.data.items()))) for s in one(src).sites)
    assert sites == [
        ("bind_all", 13, (("call", "listen"), ("host", "::"))),
        ("cors", 5, (("credentials", True), ("mode", "reflect"))),
        ("cors", 8, (("credentials", False), ("mode", "reflect"))),
        ("session_lifetime", 4, (("seconds", 31_536_000), ("setting", "maxAge"))),
        ("static", 11, (("mount", "/pub"), ("reason", "dotfiles"))),
    ]


def test_authroutes_name_is_never_a_guard_and_sites_carry_the_app():
    src = (
        HEAD
        + "const authRoutes = express.Router();\napp.use('/auth', authRoutes);\napp.delete('/x/:id', h);\n"
    )
    res = one(src)
    assert [r.auth.state for r in res.routes] == ["none"] and res.app.guards == []
    res = one(HEAD + "app.listen(3000, '0.0.0.0');\n")
    assert [(s.app_id, s.framework) for s in res.sites] == [(res.app.id, "express")]


def test_ten_thousand_routes_stay_linear():
    import time

    src = HEAD + "".join(
        f"app.post('/r{i}', (req, res) => res.json(req.body));\n" for i in range(10_000)
    )
    start = time.perf_counter()
    res = one(src)
    assert len(res.routes) == 10_000 and res.app.routes == 10_000
    assert time.perf_counter() - start < 10


def test_hostile_shapes_stay_fast():
    import time

    shapes = [
        HEAD + "a = () => " * 40_000 + "1;\napp.post('/z', h);\n",
        HEAD + "app.get('/n', (req, res) => {\n" * 3_000 + "}\n" * 3_000,
        HEAD + "app.use(mw);\n" * 5_000 + "app.post('/p', h);\n" * 5_000,
        HEAD + "const r = express.Router();\nr.use(mw);\n" * 1 + "app.use('/r', r);\n" * 5_000,
    ]
    for src in shapes:
        start = time.perf_counter()
        one(src)
        assert time.perf_counter() - start < 10


def test_require_default_of_a_compiled_module():
    src = HEAD + "app.use('/v2', require('./routes/v2').default);\n"
    v2 = "import { Router } from 'express';\nconst r = Router();\nr.get('/ping', h);\nexport default r;\n"
    assert [r.path for r in one(src, ex__routes__v2_js=v2).routes] == ["/v2/ping"]


def test_module_exports_object_of_routers():
    src = (
        HEAD + "const { users } = require('./routes');\nconst routes = require('./routes');\n"
        "app.use('/u', users);\napp.use('/p', routes.posts);\n"
    )
    idx = (
        "const express = require('express');\nconst users = express.Router();\nconst posts = express.Router();\n"
        "users.get('/me', h);\nposts.get('/all', h);\nmodule.exports = { users, posts: posts };\n"
    )
    assert sorted(r.path for r in one(src, ex__routes__index_js=idx).routes) == ["/p/all", "/u/me"]


def under_child_limits(fn):
    """Run ``fn`` with the analyzer child's own recursion limit and thread stack."""
    import sys
    import threading

    from app.analyzers.limits import RECURSION_LIMIT, THREAD_STACK_BYTES

    out: dict = {}

    def body():
        try:
            out["value"] = fn()
        except BaseException as exc:  # noqa: BLE001 - surfaced to the test below
            out["error"] = exc

    old_limit, old_stack = sys.getrecursionlimit(), threading.stack_size()
    sys.setrecursionlimit(RECURSION_LIMIT)
    threading.stack_size(THREAD_STACK_BYTES)
    try:
        worker = threading.Thread(target=body)
        worker.start()
        worker.join()
    finally:
        threading.stack_size(old_stack)
        sys.setrecursionlimit(old_limit)
    if "error" in out:
        raise out["error"]
    return out["value"]


def test_repeated_prefix_tokens_never_recurse():
    count = 10_000
    shapes = [
        HEAD + "x = " + "new " * count + "X();\napp.post('/a', h);\n",
        HEAD + "const y = " + "await " * count + "z;\napp.post('/a', h);\n",
        HEAD + "app.use(" + "... " * count + "x);\napp.post('/a', h);\n",
        HEAD + "app.use(" + "new " * count + "X());\napp.post('/a', h);\n",
        HEAD + "app.use(" + "await " * count + "mw);\napp.post('/a', h);\n",
    ]
    for src in shapes:
        res = under_child_limits(lambda src=src: one(src))
        assert [r.path for r in res.routes] == ["/a"]


def test_relative_require_path_is_not_a_guard_or_limiter_name():
    logger = "module.exports = function (req, res, next) { console.log(req.path); next(); };\n"
    src = HEAD + "app.use(require('./mw/session-logger'));\napp.delete('/notes/:id', h);\n"
    res = run({"ex/server.js": src, "ex/mw/session-logger.js": logger})
    assert [(r.auth.state, r.rate_limit.state) for r in res.routes] == [("none", "none")]
    src = HEAD + "app.use(require('./mw/rateLimiter'));\napp.delete('/notes/:id', h);\n"
    res = one(src)
    assert [(r.auth.state, r.rate_limit.state) for r in res.routes] == [("unknown", "none")]
    guard = (
        "module.exports = function (req, res, next) {\n"
        "  if (!req.session.user) return res.status(401).end();\n  next();\n};\n"
    )
    src = HEAD + "app.use(require('./mw/plain'));\napp.delete('/notes/:id', h);\n"
    res = one(src, ex__mw__plain_js=guard)
    assert [r.auth.state for r in res.routes] == ["global"]


# --- path-conditional guards (final review I6, Express part) -------------------------------------

ROUTES = "app.post('/orders', h);\napp.delete('/items/:id', h);\napp.post('/admin/x', h);\n"


def auth_by_path(src, **files):
    return {r.path: r.auth.state for r in one(src, **files).routes}


def test_guard_whose_rejection_depends_on_the_path_is_not_app_wide():
    # the reviewer's probe: the rejection's own condition reads `req.path`
    probe = HEAD + (
        "app.use((req, res, next) => { if (req.path.startsWith('/admin') && !req.session.user)"
        " return res.status(401).end(); next(); });\n" + ROUTES
    )
    assert auth_by_path(probe) == {"/orders": "none", "/items/:id": "none", "/admin/x": "global"}
    res = one(probe)
    assert [e.marker for e in res.app.guards] == ["inline_guard"]
    # a literal `startsWith` block scopes the guard to that prefix
    block = HEAD + (
        "app.use(function (req, res, next) {\n  if (req.originalUrl.startsWith('/admin')) {\n"
        "    if (!req.session.user) return res.status(401).end();\n  }\n  next();\n});\n" + ROUTES
    )
    assert auth_by_path(block) == {"/orders": "none", "/items/:id": "none", "/admin/x": "global"}
    # conditions we cannot scope make the guard unknown, never app-wide
    unscoped = [
        "if (req.originalUrl.includes('/admin') && !req.session.user) return res.sendStatus(401);",
        "if (/^\\/admin/.test(req.path) && !req.session.user) return res.sendStatus(401);",
        "if (req.url.toLowerCase().startsWith('/admin') && !req.session.user) return res.sendStatus(401);",
        "if (req.baseUrl && !req.session.user) return res.sendStatus(401);",
        "if (req.path === '/admin/x' || !req.session.user) return res.sendStatus(401);",
        "if (isPublic(req.path)) { next(); } else if (!req.cookies.sid) { return res.sendStatus(401); }",
        "return req.path.startsWith('/admin') && !req.session.user ? res.sendStatus(401) : next();",
        "switch (req.path) { case '/admin/x': if (!req.session.user) return res.sendStatus(401); }",
        "const p = req.path; if (p.startsWith(ADMIN) && !req.session.user) return res.sendStatus(401);",
        "const { url } = req; if (url.endsWith('/x') && !req.session.user) return res.sendStatus(401);",
    ]
    for body in unscoped:
        src = HEAD + f"app.use((req, res, next) => {{ {body} next(); }});\n" + ROUTES
        got = auth_by_path(src)
        assert got == {"/orders": "unknown", "/items/:id": "unknown", "/admin/x": "unknown"}, body
        assert one(src).app.guards == [], body


def test_bound_and_explicitly_named_guards_are_scoped_too():
    guard = (
        "module.exports = function requireAuth(req, res, next) {\n"
        "  if (req.path.startsWith('/admin') && !req.session.user) return res.redirect('/login');\n"
        "  next();\n};\n"
    )
    src = HEAD + "const requireAuth = require('./mw/auth');\napp.use(requireAuth);\n" + ROUTES
    assert auth_by_path(src, ex__mw__auth_js=guard) == {
        "/orders": "none",
        "/items/:id": "none",
        "/admin/x": "global",
    }
    # `req.path` is relative to the `use` path; `req.originalUrl` is not
    rel = (
        "function adminOnly(req, res, next) {\n"
        "  if (req.path.startsWith('/admin') && !req.session.user) return res.status(403).end();\n"
        "  next();\n}\n"
    )
    src = HEAD + rel + "app.use('/api', adminOnly);\napp.post('/api/admin/x', h);\n"
    src += "app.post('/api/orders', h);\napp.post('/admin/y', h);\n"
    assert auth_by_path(src) == {
        "/api/admin/x": "global",
        "/api/orders": "none",
        "/admin/y": "none",
    }
    absolute = rel.replace("req.path.startsWith('/admin')", "req.originalUrl.startsWith('/admin')")
    src = HEAD + absolute + "app.use('/api', adminOnly);\napp.post('/api/admin/x', h);\n"
    assert auth_by_path(src) == {"/api/admin/x": "none"}
    # a path-dependent route-chain member is unknown for that route
    src = HEAD + rel + "app.post('/admin/z', adminOnly, h);\napp.post('/orders', adminOnly, h);\n"
    assert auth_by_path(src) == {"/admin/z": "heuristic", "/orders": "none"}
    src = (
        HEAD
        + "app.post('/admin/z', (req, res, next) => { if (req.url.match(/a/) && !req.session.user)"
    )
    src += " return res.sendStatus(401); next(); }, h);\n"
    assert auth_by_path(src) == {"/admin/z": "unknown"}


def test_allowlist_then_guard_keeps_global():
    allow = HEAD + (
        "app.use((req, res, next) => {\n"
        "  if (req.path === '/login' || req.path.startsWith('/public/') || ['/health'].includes(req.path))\n"
        "    return next()\n"
        "  if (!req.session.user) return res.status(401).end()\n  next()\n});\n"
        + ROUTES
        + "app.post('/login', h);\napp.get('/public/a.css', h);\napp.get('/health', h);\n"
        "app.get('/:page', h);\n"
    )
    assert auth_by_path(allow) == {
        "/orders": "global",
        "/items/:id": "global",
        "/admin/x": "global",
        "/login": "none",
        "/public/a.css": "none",
        "/health": "none",
        "/:page": "unknown",
    }
    # the same allowlist as an `else`, and an unrelated earlier exit
    other = HEAD + (
        "app.use((req, res, next) => {\n  if (req.method === 'OPTIONS') return next();\n"
        "  if (req.path === '/login') { next(); } else {\n"
        "    if (!req.session.user) return res.status(401).end();\n    next();\n  }\n});\n"
        + ROUTES
        + "app.post('/login', h);\n"
    )
    assert auth_by_path(other) == {
        "/orders": "global",
        "/items/:id": "global",
        "/admin/x": "global",
        "/login": "none",
    }
    # an earlier exit for every path but one prefix scopes the guard to that prefix
    deny = HEAD + (
        "app.use((req, res, next) => {\n  if (!req.path.startsWith('/admin')) return next();\n"
        "  if (!req.session.user) return res.status(401).end();\n  next();\n});\n" + ROUTES
    )
    assert auth_by_path(deny) == {"/orders": "none", "/items/:id": "none", "/admin/x": "global"}
    # an allowlist we cannot read makes the guard unknown
    opaque = HEAD + (
        "app.use((req, res, next) => {\n  if (PUBLIC.includes(req.path)) return next();\n"
        "  if (!req.session.user) return res.status(401).end();\n  next();\n});\n" + ROUTES
    )
    assert set(auth_by_path(opaque).values()) == {"unknown"}
    # an unconditional rejection makes the guard app-wide whatever else it checks
    both = HEAD + (
        "app.use((req, res, next) => {\n  if (!req.session.user) return res.status(401).end();\n"
        "  if (req.path.startsWith('/admin') && !req.session.user.admin) return res.status(403).end();\n"
        "  next();\n});\n" + ROUTES
    )
    assert set(auth_by_path(both).values()) == {"global"}


def test_path_scope_walks_are_bounded():
    import time

    # one walk stops after _SCOPE_WALK_MAX steps: the scope is then unknown
    long_guard = HEAD + (
        "app.use((req, res, next) => {\n"
        + "x;\n" * 5_000
        + "  if (!req.session.user) return res.status(401).end();\n  next();\n});\n"
        + ROUTES
    )
    assert set(auth_by_path(long_guard).values()) == {"unknown"}
    # past _REJECT_MAX rejections the rest are unread: unknown unless an earlier one covers
    many = "".join(
        f"  if (req.path.startsWith('/p{i}/') && !req.session.user) return res.sendStatus(401);\n"
        for i in range(40)
    )
    src = HEAD + "app.use((req, res, next) => {\n" + many + "  next();\n});\n"
    src += "app.post('/p0/x', h);\napp.post('/p39/x', h);\n"
    assert auth_by_path(src) == {"/p0/x": "global", "/p39/x": "unknown"}
    # a per-file step budget: 120 guards of 30 scoped rejections each (each alone would leave
    # `/zzz` uncovered, `none`) stay fast, and the guards past the budget turn unknown
    thirty = "".join(many.splitlines(keepends=True)[:30])
    guards = "".join(
        "app.use((req, res, next) => {\n" + "y;\n" * 300 + thirty + "  next();\n});\n"
        for _ in range(120)
    )
    src = HEAD + guards + "app.post('/zzz', h);\n"
    assert auth_by_path(HEAD + guards[: len(guards) // 120] + "app.post('/zzz', h);\n") == {
        "/zzz": "none"
    }
    start = time.perf_counter()
    got = auth_by_path(src)
    assert time.perf_counter() - start < 2
    assert got == {"/zzz": "unknown"}


def test_path_copies_are_read_as_the_path():
    for copy in (
        "const p = req.path.toLowerCase();",
        "const p = String(req.originalUrl);",
        "const { pathname: p } = new URL(req.url, 'http://x');",
        "const u = new URL(req.url, 'http://x'); const p = u.pathname;",
    ):
        src = HEAD + (
            f"app.use((req, res, next) => {{ {copy}\n"
            "  if (p.startsWith('/admin') && !req.session.user) return res.sendStatus(401);\n"
            "  next();\n});\n" + ROUTES
        )
        assert set(auth_by_path(src).values()) == {"unknown"}, copy
    exact = HEAD + (
        "app.use((req, res, next) => { const p = req.path\n"
        "  if (p.startsWith('/admin') && !req.session.user) return res.sendStatus(401)\n"
        "  next()\n});\n" + ROUTES
    )
    assert auth_by_path(exact) == {"/orders": "none", "/items/:id": "none", "/admin/x": "global"}


def test_unrelated_redirect_never_makes_a_scoped_guard_app_wide():
    # an unconditional non-auth redirect must not turn the path-scoped 401 into an app-wide guard
    for first in (
        "if (req.hostname !== 'example.com') return res.redirect(301, 'https://example.com');",
        "if (!req.secure) return res.redirect('https://' + req.headers.host + req.url);",
    ):
        src = HEAD + (
            f"app.use((req, res, next) => {{ {first}\n"
            "  if (req.path.startsWith('/admin') && !req.session.user) return res.sendStatus(401);\n"
            "  next(); });\n" + ROUTES
        )
        got = auth_by_path(src)
        assert got == {"/orders": "none", "/items/:id": "none", "/admin/x": "global"}, first
    # a guard whose only rejection is a redirect is still read by it (`requireAuth` -> /login)
    only = (
        "module.exports = function requireAuth(req, res, next) {\n"
        "  if (!req.session.user) return res.redirect('/login');\n  next();\n};\n"
    )
    src = HEAD + "const requireAuth = require('./mw/auth');\napp.use(requireAuth);\n" + ROUTES
    assert set(auth_by_path(src, ex__mw__auth_js=only).values()) == {"global"}


PATH_FLAGS = {
    "some": "const needsAuth = PROTECTED.some((p) => req.path.startsWith(p));\n"
    "  if (needsAuth && !req.session.user) return res.status(401).end();",
    "prettier": "const isAdmin =\n    req.path.startsWith('/admin');\n"
    "  if (isAdmin && !req.session.user) return res.status(401).end();",
    "flag": "let needs = false;\n  if (req.path.startsWith('/admin')) needs = true;\n"
    "  if (needs && !req.session.user) return res.status(401).end();",
    "flag block": "let needs = false;\n  if (req.path.startsWith('/admin')) { needs = true; }\n"
    "  if (needs && !req.session.user) return res.status(401).end();",
    "flag in forEach": "let needs = false\n  PROTECTED.forEach((p) => { if (req.path.startsWith(p)) "
    "{ needs = true } })\n  if (needs && !req.session.user) return res.status(401).end()",
    "short circuit": "let needs = false;\n  req.path.startsWith('/admin') && (needs = true);\n"
    "  if (needs && !req.session.user) return res.status(401).end();",
    "member": "req.needsAuth = req.path.startsWith('/admin');\n"
    "  if (req.needsAuth && !req.session.user) return res.status(401).end();",
    "destructured": "const [first] = req.path.split('/').filter(Boolean);\n"
    "  if (first === 'admin' && !req.session.user) return res.status(401).end();",
    "arrow block": "const needsAuth = PROTECTED.some((p) => {\n    const lower = p.toLowerCase();\n"
    "    return req.path.startsWith(lower);\n  });\n"
    "  if (needsAuth && !req.session.user) return res.status(401).end();",
    "compound": "let needs = false;\n  needs ||= req.path.startsWith('/admin');\n"
    "  if (needs && !req.session.user) return res.status(401).end();",
    "else on a new line": "let a = false;\n  if (req.path.startsWith('/public')) {\n    log();\n  }\n"
    "  else {\n    a = true;\n  }\n  if (a && !req.session.user) return res.status(401).end();",
}


def test_path_derived_flags_make_the_guard_unknown():
    for name, body in PATH_FLAGS.items():
        src = HEAD + f"app.use((req, res, next) => {{\n  {body}\n  next();\n}});\n" + ROUTES
        got = auth_by_path(src)
        assert got == {"/orders": "unknown", "/items/:id": "unknown", "/admin/x": "unknown"}, name
        assert one(src).app.guards == [], name
    # reading the path without deciding anything keeps an unconditional guard app-wide
    logged = HEAD + (
        "app.use((req, res, next) => {\n  console.log(req.method, req.originalUrl);\n"
        "  const started = Date.now();\n  if (!req.session.user) return res.status(401).end();\n"
        "  next();\n});\n" + ROUTES
    )
    assert set(auth_by_path(logged).values()) == {"global"}
    # an exact copy still scopes to a literal prefix
    exact = HEAD + (
        "app.use((req, res, next) => {\n  const p = req.path;\n"
        "  if (p.startsWith('/admin') && !req.session.user) return res.sendStatus(401);\n"
        "  next();\n});\n" + ROUTES
    )
    assert auth_by_path(exact) == {"/orders": "none", "/items/:id": "none", "/admin/x": "global"}


def test_path_copy_tracking_is_bounded():
    # past _ALIASES_MAX path-derived locals the copies are unread: the guard turns unknown
    def copies(n):
        body = "".join(f"  const c{i} = req.path.length > {i};\n" for i in range(n))
        return (
            HEAD
            + "app.use((req, res, next) => {\n"
            + body
            + "  if (!req.session.user) return res.status(401).end();\n  next();\n});\n"
            + ROUTES
        )

    assert set(auth_by_path(copies(10)).values()) == {"global"}
    assert set(auth_by_path(copies(100)).values()) == {"unknown"}

    # past _COPY_DEPTH_MAX nested blocks the tracker stops: unknown, never app-wide
    def nested(n):
        return (
            HEAD
            + "app.use((req, res, next) => {\n  "
            + "{ " * n
            + "x; "
            + "} " * n
            + "\n  if (!req.session.user) return res.status(401).end();\n  next();\n});\n"
            + ROUTES
        )

    assert set(auth_by_path(nested(100)).values()) == {"global"}
    assert set(auth_by_path(nested(400)).values()) == {"unknown"}
