import time

import pytest

from app.analyzers.analyze import analyze
from app.analyzers.corpus import Corpus
from app.analyzers.detect import AppRoot
from app.analyzers.guards import Edge
from app.analyzers.model import Manifest, ManifestFile
from app.analyzers.routes import nuxt, sveltekit

SK = {
    "sk/src/routes/api/items/+server.ts": "export async function GET() {}\n"
    "export async function POST({ request }) { const b = await request.json(); }\nexport const fallback = async () => {};\n",
    "sk/src/routes/(app)/account/[id=integer]/+page.server.ts": "export const actions = {\n  default: async ({ request }) => {},\n  delete: async () => {},\n};\n",
    "sk/src/hooks.server.ts": "export const handle = async ({ event, resolve }) => {\n"
    "  if (event.url.pathname.startsWith('/api')) {\n    if (!event.locals.user) throw error(401, 'no');\n  }\n"
    "  return resolve(event);\n};\n",
    "sk/svelte.config.js": "export default { kit: { csrf: { checkOrigin: false } } };\n",
}
NU = {
    "nu/server/api/users.post.ts": "export default defineEventHandler(async (event) => { const b = await readBody(event); });\n",
    "nu/server/api/users/[id].get.ts": "export default defineEventHandler(() => ({}));\n",
    "nu/server/api/orders/index.ts": "export default defineEventHandler((event) => { assertMethod(event, 'POST'); });\n",
    "nu/server/routes/health.ts": "export default eventHandler(() => 'ok');\n",
    "nu/server/middleware/auth.ts": "export default defineEventHandler(async (event) => {\n"
    "  if (event.path.startsWith('/api/users')) {\n    await requireUserSession(event);\n  }\n});\n",
    "nu/nuxt.config.ts": "export default defineNuxtConfig({ modules: ['nuxt-security'] });\n",
}


def test_sveltekit_routes_actions_hooks_and_csrf():
    res = sveltekit.adapt(
        AppRoot("sveltekit", "sk", sorted(SK)[0], 1), Corpus.from_texts(SK), Edge()
    )
    got = sorted(
        (r.line, r.kind, r.methods, r.path, r.auth.state, r.csrf.state) for r in res.routes
    )
    assert got == [
        (1, "route", ["GET"], "/api/items", "global", "unknown"),
        (2, "form_action", ["POST"], "/account/:id", "none", "off"),
        (2, "route", ["POST"], "/api/items", "global", "unknown"),
        (3, "form_action", ["POST"], "/account/:id?/delete", "none", "off"),
        (3, "route", ["*"], "/api/items", "global", "unknown"),
    ]
    assert res.app.csrf_global == "off"


def test_nuxt_suffixes_middleware_scope_and_security_module():
    res = nuxt.adapt(
        AppRoot("nuxt", "nu", "nu/server/api/orders/index.ts", 1), Corpus.from_texts(NU), Edge()
    )
    got = sorted((r.path, r.methods, r.auth.state, r.rate_limit.state, r.body) for r in res.routes)
    assert got == [
        ("/api/orders", ["POST"], "none", "global", []),
        ("/api/users", ["POST"], "global", "global", ["json"]),
        ("/api/users/:id", ["GET"], "global", "global", []),
        ("/health", ["*"], "none", "global", []),
    ]
    assert [e.marker for e in res.app.limiters] == ["nuxt-security"]


# Beyond the brief's two tests: SvelteKit sequence() hooks, unreadable guard scopes, handler
# markers, limiters, cookie sites and the default csrf state.


def sk(files, root="w"):
    return sveltekit.adapt(
        AppRoot("sveltekit", root, sorted(files)[0], 1), Corpus.from_texts(files), Edge()
    )


def nu(files, root="w"):
    return nuxt.adapt(AppRoot("nuxt", root, sorted(files)[0], 1), Corpus.from_texts(files), Edge())


SK_SEQUENCE = {
    "w/src/hooks.server.js": (
        "import { sequence } from '@sveltejs/kit/hooks';\n"
        "import { RateLimiter } from 'sveltekit-rate-limiter/server';\n"
        "async function authorize({ event, resolve }) {\n"
        "  if (event.url.pathname.startsWith('/admin')) {\n"
        "    const session = await event.locals.auth();\n"
        "    if (!session) redirect(303, '/login');\n  }\n  return resolve(event);\n}\n"
        "const throttle = async ({ event, resolve }) => {\n"
        "  if (await limiter.isLimited(event)) error(429);\n  return resolve(event);\n};\n"
        "export const handle = sequence(authorize, throttle);\n"
    ),
    "w/src/routes/admin/users/+server.js": "export async function DELETE({ params }) {}\n",
    "w/src/routes/+server.ts": "export const GET = async ({ url }) => json(url.searchParams.get('q'));\n",
    "w/src/routes/login/+page.server.ts": (
        "export const actions: Actions = {\n"
        "  async default({ request, cookies }) {\n"
        "    const data = await request.formData();\n"
        "    const ok = await bcrypt.compare(data.get('password'), h);\n"
        "    cookies.set('session', t, { path: '/', httpOnly: false });\n"
        "  },\n"
        "  logout,\n"
        "} satisfies Actions;\n"
        "async function logout({ locals }) {\n"
        "  if (!locals.user) return fail(401);\n}\n"
    ),
    "w/svelte.config.js": "export default { kit: { adapter: adapter() } };\n",
}


def test_sveltekit_sequence_members_scope_limits_actions_and_cookie_sites():
    res = sk(SK_SEQUENCE)
    got = sorted(
        (r.path, r.kind, r.methods, r.auth.state, r.rate_limit.state, r.csrf.state, r.body)
        for r in res.routes
    )
    assert got == [
        ("/", "route", ["GET"], "none", "global", "unknown", ["query"]),
        ("/admin/users", "route", ["DELETE"], "global", "global", "unknown", []),
        ("/login", "form_action", ["POST"], "none", "global", "protected", ["form"]),
        ("/login?/logout", "form_action", ["POST"], "explicit", "global", "protected", []),
    ]
    assert res.app.csrf_global == "protected"
    assert [(e.marker, e.scope, e.line) for e in res.app.guards] == [
        ("locals.auth", "middleware", 5)
    ]
    assert [(e.marker, e.line) for e in res.app.limiters] == [("limiter.isLimited", 11)]
    login = next(r for r in res.routes if r.path == "/login")
    assert (login.line, login.handler, login.handler_line, login.login_handler) == (
        2,
        "default",
        2,
        True,
    )
    assert [(s.kind, s.line, s.data) for s in res.sites] == [
        ("limiter_import", 2, {"lib": "sveltekit-rate-limiter"}),
        ("set_cookie", 5, {"name": "session", "missing": ["HttpOnly"]}),
    ]


def test_sveltekit_unreadable_guard_scope_is_unknown_and_populating_hooks_are_not_guards():
    unknown = {
        "w/src/hooks.server.ts": (
            "export const handle: Handle = async ({ event, resolve }) => {\n"
            "  if (event.url.pathname === '/health') return resolve(event);\n"
            "  if (!event.locals.user) error(401);\n  return resolve(event);\n};\n"
        ),
        "w/src/routes/api/x/+server.ts": "export const POST = async () => {};\n",
    }
    assert [r.auth.state for r in sk(unknown).routes] == ["unknown"]
    populate = {
        "w/src/hooks.server.ts": (
            "export async function handle({ event, resolve }) {\n"
            "  event.locals.user = await validateSessionToken(event.cookies.get('session'));\n"
            "  return resolve(event);\n}\n"
        ),
        "w/src/routes/api/x/+server.ts": (
            "export async function POST({ locals }) {\n"
            "  if (!locals.session) throw redirect(302, '/login');\n}\n"
            "export async function PUT() { await requireAdmin(); }\n"
        ),
    }
    res = sk(populate)
    assert res.app.guards == []
    assert sorted((r.methods[0], r.auth.state) for r in res.routes) == [
        ("POST", "explicit"),
        ("PUT", "heuristic"),
    ]


NU_EXTRAS = {
    "w/server/api/login.ts": (
        "export default defineEventHandler(async (event) => {\n"
        "  if (event.method !== 'POST') throw createError({ statusCode: 405 });\n"
        "  const { email, password } = await readBody(event);\n"
        "  setCookie(event, 'session', token, { httpOnly: true });\n});\n"
    ),
    "w/server/api/search.js": (
        "export default eventHandler((event) => {\n"
        "  const q = getQuery(event);\n  if (getMethod(event) === 'GET') return q;\n"
        "});\n"
    ),
    "w/server/api/upload.put.ts": (
        "export default defineEventHandler(async (event) => {\n"
        "  const session = await getServerSession(event);\n"
        "  if (!session) throw createError({ statusCode: 401 });\n"
        "  const parts = await readMultipartFormData(event);\n});\n"
    ),
    "w/server/api/a/[...slug].ts": (
        "export default defineEventHandler(async (event) => {\n"
        "  assertMethod(event, ['GET', 'PATCH']);\n  await ratelimit.limit(ip);\n});\n"
    ),
    "w/server/routes/admin/[id].delete.js": "export default defineEventHandler(() => {});\n",
    "w/server/middleware/1.auth.ts": (
        "export default defineEventHandler(async (event) => {\n"
        "  if (getRequestURL(event).pathname !== '/api/login') {\n"
        "    const t = getCookie(event, 'auth_token');\n"
        "    if (!t) throw createError({ statusCode: 401 });\n  }\n});\n"
    ),
    "w/server/middleware/context.ts": (
        "export default defineEventHandler(async (event) => {\n"
        "  event.context.user = await getUserFromToken(event);\n});\n"
    ),
    "w/nuxt.config.ts": (
        "export default defineNuxtConfig({\n  modules: [['nuxt-security', { rateLimiter: false }],"
        " 'nuxt-csurf'],\n  security: { rateLimiter: false },\n});\n"
    ),
}


def test_nuxt_methods_body_markers_unknown_middleware_scope_csurf_and_cookies():
    res = nu(NU_EXTRAS)
    got = sorted(
        (r.path, r.methods, r.auth.state, r.rate_limit.state, r.csrf.state, r.body)
        for r in res.routes
    )
    assert got == [
        ("/admin/:id", ["DELETE"], "unknown", "none", "protected", []),
        ("/api/a/*slug", ["GET", "PATCH"], "unknown", "route", "protected", []),
        ("/api/login", ["POST"], "unknown", "none", "protected", ["json"]),
        ("/api/search", ["GET", "*"], "unknown", "none", "protected", ["query"]),
        ("/api/upload", ["PUT"], "explicit", "none", "protected", ["multipart"]),
    ]
    assert res.app.limiters == []
    assert res.app.csrf_global == "protected"
    assert [(e.marker, e.strength, e.line) for e in res.app.guards] == [
        ("getCookie", "heuristic", 3)
    ]
    login = next(r for r in res.routes if r.path == "/api/login")
    assert (login.line, login.handler, login.login_handler) == (1, "default", True)
    assert [(s.kind, s.line, s.data) for s in res.sites] == [
        ("set_cookie", 4, {"name": "session", "missing": ["Secure"]}),
    ]


def test_nuxt_rate_limit_module_and_unscoped_middleware_cover_every_route():
    files = {
        "w/server/api/me.get.ts": "export default defineEventHandler(() => ({}));\n",
        "w/server/middleware/auth.js": (
            "export default defineEventHandler(async (event) => {\n"
            "  const s = await getUserSession(event);\n"
            "  if (!s.user) throw createError({ statusCode: 401, message: 'no' });\n});\n"
        ),
        "w/nuxt.config.js": "export default defineNuxtConfig({ modules: ['@nuxt/ui', 'nuxt-rate-limit'] });\n",
    }
    res = nu(files)
    [route] = res.routes
    assert (route.auth.state, route.rate_limit.state, route.csrf.state) == (
        "global",
        "global",
        "unknown",
    )
    assert [(e.marker, e.scope) for e in res.app.limiters] == [("nuxt-rate-limit", "config")]
    assert res.app.csrf_global == "unknown"


def test_sveltekit_lib_imported_sequence_member_and_else_branches():
    imported = {
        "w/src/hooks.server.ts": (
            "import { sequence } from '@sveltejs/kit/hooks';\n"
            "import { guard as authGuard } from '$lib/server/guard';\n"
            "export const handle = sequence(authGuard);\n"
        ),
        "w/src/lib/server/guard.ts": (
            "export const guard = async ({ event, resolve }) => {\n"
            "  if (event.url.pathname.startsWith('/app')) {\n"
            "    if (!event.locals.user) redirect(303, '/login');\n  }\n"
            "  return resolve(event);\n};\n"
        ),
        "w/src/routes/app/+server.ts": "export const POST = async () => {};\n",
        "w/src/routes/other/+server.ts": "export const POST = async () => {};\n",
    }
    res = sk(imported)
    assert sorted((r.path, r.auth.state) for r in res.routes) == [
        ("/app", "global"),
        ("/other", "none"),
    ]
    assert [(e.file, e.line) for e in res.app.guards] == [("w/src/lib/server/guard.ts", 3)]
    branches = {
        "w/src/hooks.server.ts": (
            "export const handle = async ({ event, resolve }) => {\n"
            "  if (event.url.pathname.startsWith('/public')) {\n"
            "    event.locals.open = true;\n  } else {\n"
            "    if (!event.locals.user) error(403);\n  }\n"
            "  return resolve(event);\n};\n"
        ),
        "w/src/routes/api/+server.ts": "export const POST = async () => {};\n",
    }
    assert [r.auth.state for r in sk(branches).routes] == ["unknown"]


def test_hostile_hooks_and_handlers_stay_bounded():
    deep = "if (a) {" * 3000 + "}" * 3000
    checks = "if (!event.locals.user) error(401);\n" * 2000
    files = {
        "w/src/hooks.server.ts": (
            "export const handle = async ({ event, resolve }) => {\n"
            + deep
            + checks
            + "return resolve(event);\n};\n"
        ),
        "w/src/routes/+server.ts": "export const GET = async () => {" + deep + "};\n",
        "w/server/middleware/m.ts": (
            "export default defineEventHandler((event) => {"
            + "requireUserSession(event);" * 2000
            + "});\n"
        ),
        "w/server/api/x.ts": "export default defineEventHandler((event) => {" + deep + "});\n",
    }
    res = sk(files)
    assert [r.auth.state for r in res.routes] == ["global"]
    assert len(res.app.guards) == 32
    res = nu(files)
    assert [r.auth.state for r in res.routes] == ["global"]
    assert len(res.app.guards) == 32


def test_many_locals_reads_before_the_check_do_not_hide_the_guard():
    files = {
        "w/src/hooks.server.ts": (
            "export const handle = async ({ event, resolve }) => {\n"
            + "  log(event.locals.user);\n" * 100
            + "  if (!event.locals.user) error(401);\n  return resolve(event);\n};\n"
        ),
        "w/src/routes/api/+server.ts": "export const POST = async () => {};\n",
    }
    res = sk(files)
    assert [r.auth.state for r in res.routes] == ["global"]
    assert [e.line for e in res.app.guards] == [102]


SK_ROUTES = {
    "w/src/routes/api/delete/+server.ts": "export const POST = async () => {};\n",
    "w/src/routes/admin/x/+server.ts": "export const POST = async () => {};\n",
}


def _sk_hook(body):
    return {
        "w/src/hooks.server.ts": (
            "export const handle = async ({ event, resolve }) => {\n"
            + body
            + "  return resolve(event);\n};\n"
        ),
        **SK_ROUTES,
    }


def test_sveltekit_rejection_whose_own_condition_reads_the_path_is_unknown():
    shapes = [
        "  const session = await event.locals.auth();\n"
        "  if (event.url.pathname.startsWith('/dashboard') && !session)"
        " throw redirect(303, '/login');\n",
        "  const user = event.locals.user;\n"
        "  if (!user && event.url.pathname.startsWith('/admin')) {\n"
        "    throw redirect(303, '/login');\n  }\n",
        "  const user = event.locals.user;\n"
        "  if (protectedRoutes.some((p) => event.url.pathname.startsWith(p)) && !user) {\n"
        "    error(401);\n  }\n",
    ]
    for body in shapes:
        res = sk(_sk_hook(body))
        assert [r.auth.state for r in res.routes] == ["unknown", "unknown"], body
        assert len(res.app.guards) == 1, body


def test_sveltekit_rejection_inside_a_literal_prefix_block_takes_that_prefix():
    body = (
        "  const user = event.locals.user;\n"
        "  if (event.url.pathname.startsWith('/admin')) {\n"
        "    if (!user) throw redirect(303, '/login');\n  }\n"
    )
    res = sk(_sk_hook(body))
    assert sorted((r.path, r.auth.state) for r in res.routes) == [
        ("/admin/x", "global"),
        ("/api/delete", "none"),
    ]


NU_ROUTES = {
    "w/server/api/public.post.ts": "export default defineEventHandler(() => ({}));\n",
    "w/server/api/admin/users.post.ts": "export default defineEventHandler(() => ({}));\n",
}


def _nu_middleware(body):
    return {
        "w/server/middleware/auth.ts": (
            "export default defineEventHandler(async (event) => {\n" + body + "});\n"
        ),
        **NU_ROUTES,
    }


def test_nuxt_rejection_whose_own_condition_reads_the_path_is_unknown():
    for call in ("getServerSession", "getUserSession"):
        shapes = [
            f"  const session = await {call}(event);\n"
            "  if (event.path.startsWith('/api/admin') && !session)"
            " throw createError({ statusCode: 401 });\n",
            f"  const session = await {call}(event);\n"
            "  if (!session && getRequestURL(event).pathname.startsWith('/api/admin')) {\n"
            "    throw createError({ statusCode: 401 });\n  }\n",
        ]
        for body in shapes:
            res = nu(_nu_middleware(body))
            assert [r.auth.state for r in res.routes] == ["unknown", "unknown"], body
            assert len(res.app.guards) == 1, body


def test_nuxt_rejection_inside_a_literal_prefix_block_takes_that_prefix():
    body = (
        "  const session = await getServerSession(event);\n"
        "  if (event.path.startsWith('/api/admin')) {\n"
        "    if (!session) throw createError({ statusCode: 401 });\n  }\n"
    )
    res = nu(_nu_middleware(body))
    assert sorted((r.path, r.auth.state) for r in res.routes) == [
        ("/api/admin/users", "global"),
        ("/api/public", "none"),
    ]


def test_ten_thousand_deep_sveltekit_set_cookie_array_stays_bounded(tmp_path):
    deep = "[" * 10_000 + "'a=b'" + "]" * 10_000
    files = {
        "package.json": '{"dependencies": {"@sveltejs/kit": "2"}}',
        "src/routes/api/x/+server.ts": (
            "export async function GET() {\n  return new Response('ok', { headers: "
            "{ 'Set-Cookie': " + deep + " } });\n}\n"
        ),
    }
    for rel, data in files.items():
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text(data)
    manifest = Manifest(
        str(tmp_path),
        [ManifestFile(rel, None, (tmp_path / rel).stat().st_size, []) for rel in sorted(files)],
        None,
        {},
    )
    started = time.monotonic()
    out = analyze(tmp_path, manifest)
    assert time.monotonic() - started < 2
    assert out.status == "ran" and [r.path for r in out.routes] == ["/api/x"]


def test_twenty_thousand_sequence_members_over_two_thousand_imports_stay_fast():
    """I4: each ``sequence`` member used to rescan every top-level import of the hooks file."""
    bindings, members, routes = 2000, 20_000, 500
    hooks = "import { sequence } from '@sveltejs/kit/hooks';\n"
    hooks += "".join(f"import {{ g{k} }} from '$lib/server/hooks';\n" for k in range(bindings))
    hooks += "export const handle = sequence("
    hooks += ", ".join(f"g{k % bindings}" for k in range(members)) + ");\n"
    lib = (
        "export const g0 = async ({ event, resolve }) => {\n"
        "  if (event.url.pathname.startsWith('/admin')) {\n"
        "    if (!event.locals.user) error(401);\n  }\n"
        "  return resolve(event);\n};\n"
    )
    lib += "".join(
        f"export const g{k} = async ({{ event, resolve }}) => resolve(event);\n"
        for k in range(1, bindings)
    )
    files = {"w/src/hooks.server.ts": hooks, "w/src/lib/server/hooks.ts": lib}
    for k in range(routes):
        files[f"w/src/routes/r{k}/+server.ts"] = "export const POST = async () => {};\n"
    files["w/src/routes/admin/x/+server.ts"] = "export const POST = async () => {};\n"
    corpus = Corpus.from_texts(files)
    started = time.monotonic()
    res = sveltekit.adapt(AppRoot("sveltekit", "w", sorted(files)[0], 1), corpus, Edge())
    assert time.monotonic() - started < 2
    assert [(e.marker, e.file, e.line) for e in res.app.guards] == [
        ("locals.user", "w/src/lib/server/hooks.ts", 3)
    ]
    states = {r.path: r.auth.state for r in res.routes}
    assert len(states) == routes + 1
    assert states.pop("/admin/x") == "global"
    assert set(states.values()) == {"none"}


def test_sequence_member_named_twice_is_one_guard_and_the_first_import_binding_wins():
    files = {
        "w/src/hooks.server.ts": (
            "import { sequence } from '@sveltejs/kit/hooks';\n"
            "import { nothing as authGuard } from 'some-package';\n"
            "import { authGuard } from '$lib/guard';\n"
            "import { guard } from '$lib/guard';\n"
            "export const handle = sequence(guard, guard, authGuard);\n"
        ),
        "w/src/lib/guard.ts": (
            "export const guard = async ({ event, resolve }) => {\n"
            "  if (!event.locals.user) error(401);\n  return resolve(event);\n};\n"
            "export const authGuard = async ({ event, resolve }) => {\n"
            "  if (!event.locals.session) error(403);\n  return resolve(event);\n};\n"
        ),
        "w/src/routes/api/+server.ts": "export const POST = async () => {};\n",
    }
    res = sk(files)
    # ``authGuard`` is first bound to an unresolvable package import: no guard from it
    assert [(e.marker, e.line) for e in res.app.guards] == [("locals.user", 2)]
    assert [r.auth.state for r in res.routes] == ["global"]


# --- path-derived locals (FU1) -------------------------------------------------------------------

_SK_FLAG = (
    "  const path = event.url.pathname;\n"
    "  const isProtected = ['/admin', '/dashboard'].includes(path);\n"
    "  if (isProtected && !event.locals.user) {\n    throw redirect(303, '/login');\n  }\n"
)
SK_FLAG_BODIES = {
    "includes_redirect": _SK_FLAG,
    "error401": _SK_FLAG.replace("throw redirect(303, '/login');", "error(401, 'no');"),
    "some_startswith": _SK_FLAG.replace(
        "['/admin', '/dashboard'].includes(path)", "PROTECTED.some((p) => path.startsWith(p))"
    ),
    "no_semicolons": _SK_FLAG.replace(";\n", "\n"),
    "destructured_url": (
        "  const { url, locals } = event;\n"
        "  const needs = url.pathname.startsWith('/admin');\n"
        "  if (!locals.user && needs) throw redirect(303, '/login');\n"
    ),
    "flag_block": (
        "  const isAdmin = event.url.pathname.startsWith('/admin');\n"
        "  if (isAdmin) {\n    if (!event.locals.user) throw redirect(303, '/login');\n  }\n"
    ),
}


@pytest.mark.parametrize("body", SK_FLAG_BODIES.values(), ids=SK_FLAG_BODIES.keys())
def test_sveltekit_guard_on_a_path_derived_local_is_unknown(body):
    res = sk(_sk_hook(body))
    assert [r.auth.state for r in res.routes] == ["unknown", "unknown"]
    assert len(res.app.guards) == 1


def test_sveltekit_unconditional_guard_next_to_path_locals_stays_global():
    body = (
        "  const { url, locals } = event;\n  const next = url.pathname;\n"
        "  if (!locals.user) throw redirect(303, '/login?next=' + next);\n"
    )
    res = sk(_sk_hook(body))
    assert [r.auth.state for r in res.routes] == ["global", "global"]


def test_sveltekit_exact_path_copy_keeps_a_literal_prefix():
    body = (
        "  const p = event.url.pathname;\n"
        "  if (p.startsWith('/admin')) {\n"
        "    if (!event.locals.user) throw redirect(303, '/login');\n  }\n"
    )
    res = sk(_sk_hook(body))
    assert sorted((r.path, r.auth.state) for r in res.routes) == [
        ("/admin/x", "global"),
        ("/api/delete", "none"),
    ]


def test_nuxt_guard_on_a_path_derived_local_is_unknown():
    body = (
        "  const session = await getServerSession(event);\n"
        "  const isAdmin = ['/api/admin/users'].includes(event.path);\n"
        "  if (isAdmin && !session) throw createError({ statusCode: 401 });\n"
    )
    res = nu(_nu_middleware(body))
    assert [r.auth.state for r in res.routes] == ["unknown", "unknown"]
    assert len(res.app.guards) == 1
