import time

import pytest

from app.analyzers.analyze import analyze
from app.analyzers.corpus import Corpus
from app.analyzers.detect import AppRoot
from app.analyzers.guards import Edge
from app.analyzers.model import Manifest, ManifestFile
from app.analyzers.routes.nextjs import adapt

MIDDLEWARE = """import { getToken } from 'next-auth/jwt';
export async function middleware(req) {
  const token = await getToken({ req });
  if (!token) return NextResponse.redirect(new URL('/login', req.url));
}
export const config = { matcher: ['/api/:path*'] };
"""
APP_ROUTER = {
    "ar/middleware.ts": MIDDLEWARE,
    "ar/app/api/orders/[id]/route.ts": "export async function GET(req) {}\nexport async function DELETE(req) {}\n",
    "ar/app/(shop)/api/cart/route.ts": "export const POST = async (req) => { const b = await req.json(); };\n",
    "ar/app/webhooks/stripe/route.ts": "export async function POST(req) { stripe.webhooks.constructEvent(b, s, k); }\n",
    "ar/app/actions.ts": "'use server'\nexport async function saveNote(form) {}\n",
    "ar/app/page.tsx": "export default function Page() { return null }\n",
    "ar/app/_private/route.ts": "export async function GET() {}\n",
    "ar/app/@modal/route.ts": "export async function GET() {}\n",
}


def run(files, root="ar"):
    return adapt(AppRoot("nextjs", root, sorted(files)[0], 1), Corpus.from_texts(files), Edge())


def test_app_router_middleware_matcher_scopes_the_guard():
    res = run(APP_ROUTER)
    got = sorted((r.file, r.line, r.kind, r.methods, r.path, r.auth.state) for r in res.routes)
    assert got == [
        ("ar/app/(shop)/api/cart/route.ts", 1, "route", ["POST"], "/api/cart", "global"),
        (
            "ar/app/actions.ts",
            2,
            "server_action",
            ["POST"],
            "action:ar/app/actions.ts#saveNote",
            "none",
        ),
        ("ar/app/api/orders/[id]/route.ts", 1, "route", ["GET"], "/api/orders/:id", "global"),
        ("ar/app/api/orders/[id]/route.ts", 2, "route", ["DELETE"], "/api/orders/:id", "global"),
        ("ar/app/webhooks/stripe/route.ts", 1, "route", ["POST"], "/webhooks/stripe", "none"),
    ]
    assert next(r for r in res.routes if r.path == "/webhooks/stripe").markers == {
        "webhook_signature"
    }
    assert next(r for r in res.routes if r.path == "/api/cart").body == ["json"]
    broken = {
        **APP_ROUTER,
        "ar/middleware.ts": MIDDLEWARE.replace("'/api/:path*'", "'/:path((?!x).*)'"),
    }
    assert {r.auth.state for r in run(broken).routes} == {"unknown"}


SESSION = """// Session API route.
import type { NextApiRequest, NextApiResponse } from 'next';
import jwt from 'jsonwebtoken';

const SESSION_SECRET = 'x';

export default function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method === 'POST') {
    const token = jwt.sign({ user: req.body.user }, 'k', { algorithm: 'none' });
    res.setHeader('Set-Cookie', `vs_session=${token}; Path=/`);
    return res.json({ token });
  }
  const claims = jwt.decode(String(req.query.token));
  res.json({ claims });
}
"""
PAGES = {
    "nx/pages/api/session.ts": SESSION,
    "nx/pages/api/users/[id].ts": "export default async function handler(req, res) {\n  switch (req.method) {\n"
    "    case 'GET': return res.json({});\n    case 'DELETE': return res.status(204).end();\n"
    "    default: return res.status(405).end();\n  }\n}\n",
    "nx/pages/api/index.ts": "export default withApiAuthRequired(async function handler(req, res) { res.json({}); });\n",
    "nx/pages/product/[id].tsx": "export default function P() { return null }\n",
}


def test_pages_router_methods_auth_and_cookie_sites():
    res = run(PAGES, root="nx")
    got = sorted((r.file, r.line, r.methods, r.path, r.auth.state, r.classes) for r in res.routes)
    assert got == [
        ("nx/pages/api/index.ts", 1, ["*"], "/api", "explicit", []),
        ("nx/pages/api/session.ts", 7, ["POST", "*"], "/api/session", "none", ["login"]),
        ("nx/pages/api/users/[id].ts", 1, ["GET", "DELETE"], "/api/users/:id", "none", ["data"]),
    ]
    assert [(s.kind, s.line, s.data) for s in res.sites] == [
        ("set_cookie", 10, {"name": "vs_session", "missing": ["HttpOnly", "Secure"]})
    ]


# Beyond the brief's two tests: the other method-guard forms, login markers and header values.
GUARDS = {
    "w/pages/api/a.js": (
        "async function handler(req, res) {\n"
        "  if (req.method !== 'POST') { return res.status(405).end() }\n"
        "  const { password } = req.body;\n"
        "  await bcrypt.compare(password, h);\n"
        "  req.session.user = 1;\n"
        "  res.setHeader('Set-Cookie', [serialize('sid', v, { httpOnly: true }), 'x=1; Secure; HttpOnly']);\n"
        "}\nexport default handler;\n"
    ),
    "w/pages/api/b.ts": (
        "export default async (req, res) => {\n"
        "  if (!['GET', 'HEAD'].includes(req.method)) return res.status(405).end();\n"
        "  res.json(req.query)\n}\n"
    ),
    "w/pages/api/c/index.ts": "export default function h(request, response) { if ('PUT' === request.method) {} }\n",
    "w/middleware.js": "export { default } from 'next-auth/middleware';\nexport const config = { matcher: '/api/c/:path*' };\n",
}


def test_pages_guard_forms_login_markers_and_header_values():
    res = run(GUARDS, root="w")
    got = sorted(
        (r.file, r.line, r.handler_line, r.methods, r.auth.state, r.body) for r in res.routes
    )
    assert got == [
        ("w/pages/api/a.js", 8, 1, ["POST"], "none", ["json"]),
        ("w/pages/api/b.ts", 1, 1, ["GET", "HEAD"], "none", ["query"]),
        ("w/pages/api/c/index.ts", 1, 1, ["PUT", "*"], "global", []),
    ]
    a = next(r for r in res.routes if r.path == "/api/a")
    assert a.login_handler and a.markers == {"reads_password", "session_write"}
    assert [(s.line, s.data) for s in res.sites] == [
        (6, {"name": "sid", "missing": ["Secure"]}),
        (6, {"name": "x", "missing": []}),
    ]


APP_EXTRAS = {
    "w/src/app/api/auth/[...nextauth]/route.ts": (
        "import NextAuth from 'next-auth';\nconst handler = NextAuth(authOptions);\n"
        "export { handler as GET, handler as POST };\n"
    ),
    "w/src/app/api/r/route.ts": (
        "import { Ratelimit } from '@upstash/ratelimit';\n"
        "export const POST = async (request: Request): Promise<Response> => {\n"
        "  const { success } = await ratelimit.limit(ip);\n"
        "  return new Response('ok', { headers: { 'Set-Cookie': `auth=${t}; HttpOnly; Secure` } });\n}\n"
        "export const GET = withAuth(async (req) => NextResponse.json(await db.select().limit(10)))\n"
    ),
    "w/src/app/login/actions.ts": (
        "'use server'\nimport { cookies } from 'next/headers';\n"
        "export async function signIn(formData) {\n  const pw = formData.get('password');\n"
        "  (await cookies()).set('session', 'x', { httpOnly: true });\n"
        "  const store = await cookies();\n  store.set({ name: 'token', value: 'v', secure: true });\n}\n"
        "export function notAnAction() {}\n"
    ),
    "w/src/app/dash/page.tsx": (
        "export default function P() {\n  async function inner() { 'use server' }\n  return null\n}\n"
        "export async function remove(fd) { 'use server'; await db.delete(); }\n"
    ),
}


def test_export_lists_handler_limits_inline_actions_and_cookie_stores():
    res = run(APP_EXTRAS, root="w")
    got = sorted(
        (r.line, r.kind, r.methods, r.path, r.auth.state, r.rate_limit.state) for r in res.routes
    )
    assert got == [
        (2, "route", ["POST"], "/api/r", "none", "route"),
        (3, "route", ["GET"], "/api/auth/*nextauth", "heuristic", "none"),
        (3, "route", ["POST"], "/api/auth/*nextauth", "heuristic", "none"),
        (3, "server_action", ["POST"], "action:w/src/app/login/actions.ts#signIn", "none", "none"),
        (5, "server_action", ["POST"], "action:w/src/app/dash/page.tsx#remove", "none", "none"),
        (6, "route", ["GET"], "/api/r", "explicit", "none"),
    ]
    by_path = {(r.path, r.methods[0]): r for r in res.routes}
    assert by_path[("/api/r", "GET")].rate_limit.state == "none"  # a query builder's .limit(
    signin = by_path[("action:w/src/app/login/actions.ts#signIn", "POST")]
    assert signin.login_handler and signin.markers == {"reads_password"}
    assert [(s.kind, s.file.rsplit("/", 2)[-2], s.line, s.data) for s in res.sites] == [
        ("limiter_import", "r", 1, {"lib": "@upstash/ratelimit"}),
        ("set_cookie", "r", 4, {"name": "auth", "missing": []}),
        ("set_cookie", "login", 5, {"name": "session", "missing": ["Secure"]}),
        ("set_cookie", "login", 7, {"name": "token", "missing": ["HttpOnly"]}),
    ]


def test_limiter_middleware_with_an_unreadable_matcher_is_unknown_and_guard_redirects_count():
    limiter = {
        "w/middleware.ts": "export async function middleware(req) { await ratelimit.limit(ip); }\n"
        "export const config = { matcher: [{ source: '/api/:p*', has: [{ type: 'header', key: 'x' }] }] };\n",
        "w/app/api/x/route.ts": "export async function POST() {}\n",
    }
    [route] = run(limiter, root="w").routes
    assert (route.auth.state, route.rate_limit.state) == ("none", "unknown")
    redirect = {
        "w/middleware.ts": "export function middleware(req) {\n  const url = req.nextUrl.clone();\n"
        "  url.pathname = '/sign-in';\n  return NextResponse.redirect(url);\n}\n",
        "w/app/api/y/route.js": "export async function GET() {}\n",
    }
    res = run(redirect, root="w")
    assert [r.auth.state for r in res.routes] == ["global"]
    assert [(e.marker, e.scope, e.line) for e in res.app.guards] == [
        ("redirect:login", "middleware", 4)
    ]


TYPED = {
    "w/app/api/orders/route.ts": (
        "export async function DELETE(req: Request): Promise<Response | { e: 1 }> {\n"
        "  const s = await auth();\n}\n"
        "export const POST = async (req: Request): Promise<NextResponse<{ id: string }>> => {\n"
        "  await getServerSession(o);\n};\n"
        "export const PUT = async (req: Request): Promise<Map<string, () => void>> => {\n"
        "  await getServerSession(o);\n};\n"
    ),
    "w/pages/api/t.ts": (
        "export default async function h(req: NextApiRequest, res: NextApiResponse<{ ok: boolean }>)"
        ": Promise<{ ok: boolean }[]> {\n"
        "  if (req.method !== 'POST') return res.status(405).end();\n"
        "  await getServerSession(req, res, o);\n}\n"
    ),
    "w/pages/api/u.ts": (
        "const h = (req, res): (() => { a: 1 }) | void => {\n"
        "  if (req.method !== 'GET') return;\n  await getServerSession(req, res, o);\n};\n"
        "export default h;\n"
    ),
}


def test_return_type_annotations_with_object_literals_keep_the_handler_body():
    res = run(TYPED, root="w")
    got = sorted((r.file, r.line, r.handler_line, r.methods, r.auth.state) for r in res.routes)
    assert got == [
        ("w/app/api/orders/route.ts", 1, 1, ["DELETE"], "explicit"),
        ("w/app/api/orders/route.ts", 4, 4, ["POST"], "explicit"),
        ("w/app/api/orders/route.ts", 7, 7, ["PUT"], "explicit"),
        ("w/pages/api/t.ts", 1, 1, ["POST"], "explicit"),
        ("w/pages/api/u.ts", 5, 1, ["GET"], "explicit"),
    ]


def project(tmp_path, files):
    for rel, data in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(data)
    mf = [ManifestFile(rel, None, (tmp_path / rel).stat().st_size, []) for rel in sorted(files)]
    return Manifest(str(tmp_path), mf, None, {})


def _deep_set_cookie(depth):
    return "[" * depth + "'a=b'" + "]" * depth


def test_ten_thousand_deep_set_cookie_arrays_stay_bounded(tmp_path):
    files = {
        "package.json": '{"dependencies": {"next": "14"}}',
        "app/api/x/route.ts": (
            "export async function GET() {\n  return new Response('ok', { headers: "
            "{ 'Set-Cookie': " + _deep_set_cookie(10_000) + " } });\n}\n"
        ),
        "pages/api/y.ts": (
            "export default function h(req, res) {\n"
            "  res.setHeader('Set-Cookie', " + _deep_set_cookie(10_000) + ");\n}\n"
        ),
    }
    started = time.monotonic()
    out = analyze(tmp_path, project(tmp_path, files))
    assert time.monotonic() - started < 2
    assert out.status == "ran"
    assert sorted(r.path for r in out.routes) == ["/api/x", "/api/y"]


def test_set_cookie_arrays_are_read_to_the_depth_cap_only():
    shallow = "[[['a=1; HttpOnly; Secure']]]"  # three arrays: read
    deeper = "[[[['b=1']]]]"  # four: past the cap, not read
    files = {
        "w/app/api/x/route.ts": (
            "export async function GET() {\n"
            f"  return new Response('ok', {{ headers: {{ 'Set-Cookie': {shallow} }} }});\n"
            f"}}\nexport async function POST() {{\n"
            f"  return new Response('ok', {{ headers: {{ 'Set-Cookie': {deeper} }} }});\n}}\n"
        ),
    }
    res = run(files, root="w")
    assert [(s.line, s.data) for s in res.sites] == [(2, {"name": "a", "missing": []})]


MW_ROUTES = {
    "w/app/api/orders/route.ts": "export async function POST() {}\n",
    "w/app/api/items/route.ts": "export async function DELETE() {}\n",
    "w/app/api/admin/x/route.ts": "export async function POST() {}\n",
}


def _mw(body, matcher=""):
    return {
        "w/middleware.ts": (
            "import { getToken } from 'next-auth/jwt';\nimport { NextResponse } from 'next/server';\n"
            "export async function middleware(req) {\n"
            + body
            + "  return NextResponse.next();\n}\n"
            + matcher
        ),
        **MW_ROUTES,
    }


def _states(res):
    return sorted((r.path, r.auth.state) for r in res.routes)


def test_middleware_guard_inside_a_literal_pathname_prefix_takes_that_prefix():
    body = (
        "  if (req.nextUrl.pathname.startsWith('/api/admin')) {\n"
        "    const token = await getToken({ req });\n"
        "    if (!token) return NextResponse.redirect(new URL('/login', req.url));\n  }\n"
    )
    res = run(_mw(body), root="w")
    assert _states(res) == [
        ("/api/admin/x", "global"),
        ("/api/items", "none"),
        ("/api/orders", "none"),
    ]
    # the matcher still narrows the prefixed guard
    res = run(_mw(body, "export const config = { matcher: ['/api/items'] };\n"), root="w")
    assert _states(res) == [
        ("/api/admin/x", "none"),
        ("/api/items", "none"),
        ("/api/orders", "none"),
    ]


def test_middleware_guard_under_a_path_condition_is_unknown():
    shapes = [
        # the marker under a non-literal path condition
        "  if (protectedPaths.some((p) => req.nextUrl.pathname.startsWith(p))) {\n"
        "    const token = await getToken({ req });\n"
        "    if (!token) return NextResponse.redirect(new URL('/login', req.url));\n  }\n",
        # the rejection's own condition reads the path
        "  const token = await getToken({ req });\n"
        "  if (req.nextUrl.pathname.startsWith('/api/admin') && !token)"
        " return NextResponse.redirect(new URL('/login', req.url));\n",
        # an allowlist that exits for some paths before the guard
        "  const { pathname } = req.nextUrl;\n"
        "  if (pathname.startsWith('/api/public')) return NextResponse.next();\n"
        "  const token = await getToken({ req });\n"
        "  if (!token) return NextResponse.redirect(new URL('/login', req.url));\n",
        # the else of a branch on the path
        "  if (req.nextUrl.pathname === '/api/health') {\n    console.log('h');\n  } else {\n"
        "    const token = await getToken({ req });\n"
        "    if (!token) return new NextResponse(null, { status: 401 });\n  }\n",
        # a marker in the brace-less consequent of an if on the path (no rejection follows)
        "  if (req.nextUrl.pathname.startsWith('/api/admin')) await getToken({ req, raw: true });\n",
        # a marker in the brace-less else of an if
        "  if (isPublic(req)) console.log('x');\n  else await getToken({ req, raw: true });\n",
        # a ternary on the path
        "  const token = req.nextUrl.pathname.startsWith('/api/admin') ? await getToken({ req }) : 1;\n"
        "  if (!token) return NextResponse.redirect(new URL('/login', req.url));\n",
        # a switch on the path
        "  switch (req.nextUrl.pathname) {\n    case '/api/admin/x': {\n"
        "      const token = await getToken({ req });\n"
        "      if (!token) return NextResponse.redirect(new URL('/login', req.url));\n    }\n  }\n",
        # only a login redirect, under a path condition
        "  if (req.nextUrl.pathname.startsWith('/api') && !req.cookies.get('sid'))"
        " return NextResponse.redirect(new URL('/login', req.url));\n",
    ]
    for body in shapes:
        res = run(_mw(body), root="w")
        assert {r.auth.state for r in res.routes} == {"unknown"}, body
        assert res.app.guards, body


def test_path_conditional_middleware_limiter_is_unknown_or_prefixed():
    res = run(
        _mw("  if (req.nextUrl.pathname !== '/api/orders') await ratelimit.limit(ip);\n"), root="w"
    )
    assert {r.rate_limit.state for r in res.routes} == {"unknown"}
    res = run(
        _mw(
            "  if (req.nextUrl.pathname.startsWith('/api/admin')) {\n"
            "    await ratelimit.limit(ip);\n  }\n"
        ),
        root="w",
    )
    assert sorted((r.path, r.rate_limit.state) for r in res.routes) == [
        ("/api/admin/x", "global"),
        ("/api/items", "none"),
        ("/api/orders", "none"),
    ]


def test_unconditional_middleware_guards_stay_global():
    body = (
        "  const { pathname } = req.nextUrl;\n"
        "  const token = await getToken({ req });\n"
        "  if (!token) return NextResponse.redirect(new URL(`/login?next=${pathname}`, req.url));\n"
    )
    res = run(_mw(body), root="w")
    assert {r.auth.state for r in res.routes} == {"global"}
    # the matcher allowlist form keeps its current state
    res = run(_mw(body, "export const config = { matcher: ['/api/admin/:path*'] };\n"), root="w")
    assert _states(res) == [
        ("/api/admin/x", "global"),
        ("/api/items", "none"),
        ("/api/orders", "none"),
    ]


def test_hostile_middleware_stays_bounded_and_marks_the_overflow_unknown():
    deep = "if (a) {" * 3000 + "}" * 3000
    body = (
        deep
        + "  if (req.nextUrl.pathname.startsWith('/api/admin')) {\n"
        + "    const t = await getToken({ req }); if (!t) return NextResponse.redirect('/login');\n"
        * 2000
        + "  }\n"
    )
    started = time.monotonic()
    res = run(_mw(body), root="w")
    assert time.monotonic() - started < 2
    # 32 scoped guards (their redirects are their rejections) and one unknown stand-in for
    # the rest; the unpaired redirects after it, one per distinct scope (the prefix, and the
    # unknown stand-in past their own cap)
    assert len(res.app.guards) == 35
    assert [(e.marker, e.line) for e in res.app.guards[32:]] == [
        ("getToken", 37),
        ("redirect:login", 37),
        ("redirect:login", 69),
    ]
    assert _states(res) == [
        ("/api/admin/x", "global"),
        ("/api/items", "unknown"),
        ("/api/orders", "unknown"),
    ]


def test_a_param_segment_that_may_match_the_prefix_is_unknown():
    body = (
        "  if (req.nextUrl.pathname.startsWith('/api/users/admin')) {\n"
        "    const token = await getToken({ req });\n"
        "    if (!token) return NextResponse.redirect(new URL('/login', req.url));\n  }\n"
    )
    files = {
        **_mw(body),
        "w/app/api/users/[id]/route.ts": "export async function DELETE() {}\n",
        "w/app/api/users/admin/route.ts": "export async function DELETE() {}\n",
    }
    got = dict(_states(run(files, root="w")))
    assert (got["/api/users/:id"], got["/api/users/admin"], got["/api/orders"]) == (
        "unknown",
        "global",
        "none",
    )


def _matcher(entries):
    return "export const config = { matcher: [" + ", ".join(f"'{e}'" for e in entries) + "] };\n"


GUARD = (
    "  const token = await getToken({ req });\n"
    "  if (!token) return NextResponse.redirect(new URL('/login', req.url));\n"
)


def test_matcher_entries_are_capped_in_number_and_length():
    at_cap = [f"/api/z{i}" for i in range(31)] + ["/api/orders"]
    assert dict(_states(run(_mw(GUARD, _matcher(at_cap)), root="w")))["/api/orders"] == "global"
    over = [*at_cap, "/api/items"]
    assert {r.auth.state for r in run(_mw(GUARD, _matcher(over)), root="w").routes} == {"unknown"}
    long_ok = "/api/orders" + "/x" * ((256 - 11) // 2) + "/" * ((256 - 11) % 2)
    assert len(long_ok) == 256
    got = dict(_states(run(_mw(GUARD, _matcher([long_ok, "/api/items"])), root="w")))
    assert got["/api/items"] == "global"
    too_long = long_ok + "x"
    res = run(_mw(GUARD, _matcher([too_long, "/api/items"])), root="w")
    assert {r.auth.state for r in res.routes} == {"unknown"}


def test_a_matcher_timeout_is_sticky(monkeypatch):
    from app.analyzers.routes import nextjs

    calls = []

    class Slow:
        def match(self, path, timeout=None):
            calls.append(path)
            raise TimeoutError

    real = nextjs.regex
    monkeypatch.setattr(
        nextjs,
        "regex",
        type("R", (), {"compile": staticmethod(lambda p: Slow()), "error": real.error}),
    )
    files = {
        **_mw(GUARD, _matcher(["/api/:path*"])),
        **{f"w/app/api/r{i}/route.ts": "export async function POST() {}\n" for i in range(20)},
    }
    corpus = Corpus.from_texts(files)
    res = adapt(AppRoot("nextjs", "w", sorted(files)[0], 1), corpus, Edge())
    assert {r.auth.state for r in res.routes} == {"unknown"}
    assert len(calls) == 1 and corpus.counter["regex_timeouts"] == 1


def test_a_wrapped_middleware_callback_scopes_the_wrapper():
    def wrapped(body):
        return {
            "w/middleware.ts": "import { auth } from './auth';\n"
            "export default auth((req) => {\n" + body + "});\n",
            **MW_ROUTES,
        }

    res = run(
        wrapped(
            "  if (!req.auth && req.nextUrl.pathname !== '/login') {\n"
            "    return Response.redirect(new URL('/login', req.nextUrl.origin));\n  }\n"
        ),
        root="w",
    )
    assert {r.auth.state for r in res.routes} == {"unknown"}
    assert [e.marker for e in res.app.guards] == ["auth"]
    res = run(
        wrapped(
            "  if (!req.auth) return Response.redirect(new URL('/login', req.nextUrl.origin));\n"
        ),
        root="w",
    )
    assert {r.auth.state for r in res.routes} == {"global"}


# --- path-derived locals (FU1): a flag computed from the request path scopes like the path ----

_REDIRECT = "return NextResponse.redirect(new URL('/login', req.url));"
_FLAG = (
    "  const path = req.nextUrl.pathname;\n"
    "  const isProtected = ['/api/admin', '/dashboard'].includes(path);\n"
    "  const token = await getToken({ req });\n"
    "  if (isProtected && !token) {\n    " + _REDIRECT + "\n  }\n"
)
FLAG_BODIES = {
    "includes": _FLAG,
    "status401": _FLAG.replace(_REDIRECT, "return new NextResponse(null, { status: 401 });"),
    "some_startswith": _FLAG.replace(
        "['/api/admin', '/dashboard'].includes(path)", "PROTECTED.some((p) => path.startsWith(p))"
    ),
    "no_semicolons": _FLAG.replace(";\n", "\n"),
    "flag_block": (
        "  const { pathname } = req.nextUrl;\n"
        "  const isProtected = pathname.startsWith('/api/admin');\n"
        "  if (isProtected) {\n    const token = await getToken({ req });\n"
        "    if (!token) " + _REDIRECT + "\n  }\n"
    ),
    "transitive": (
        "  const url = req.nextUrl;\n  const p = url.pathname;\n  const lower = p.toLowerCase();\n"
        "  const needs = lower.startsWith('/api/admin');\n  const token = await getToken({ req });\n"
        "  if (needs && !token) " + _REDIRECT + "\n"
    ),
    "block_set": (
        "  let needs = false;\n"
        "  if (req.nextUrl.pathname.startsWith('/api/admin')) { needs = true }\n"
        "  const token = await getToken({ req });\n"
        "  if (needs && !token) " + _REDIRECT + "\n"
    ),
    "braceless_set": (
        "  let needs = false;\n"
        "  for (const p of PROTECTED) if (req.nextUrl.pathname.startsWith(p)) needs = true;\n"
        "  const token = await getToken({ req });\n"
        "  if (!token && needs) " + _REDIRECT + "\n"
    ),
    "later_assignment": (
        "  let needs;\n  needs = PROTECTED.includes(req.nextUrl.pathname);\n"
        "  const token = await getToken({ req });\n"
        "  if (needs && !token) " + _REDIRECT + "\n"
    ),
    "getuser_flag": (
        "  const supabase = createServerClient(URL, KEY, { cookies: {} });\n"
        "  const { data: { user } } = await supabase.auth.getUser();\n"
        "  const isProtected = req.nextUrl.pathname.startsWith('/dashboard');\n"
        "  if (!user && isProtected) {\n    " + _REDIRECT + "\n  }\n"
    ),
    "allowlist_flag": (
        "  const isPublic = ['/api/items'].includes(req.nextUrl.pathname);\n"
        "  if (isPublic) return NextResponse.next();\n" + GUARD
    ),
    "ternary_flag": (
        "  const isProtected = req.nextUrl.pathname.startsWith('/api/admin');\n"
        "  const token = isProtected ? await getToken({ req }) : 1;\n"
        "  if (!token) " + _REDIRECT + "\n"
    ),
}


@pytest.mark.parametrize("body", FLAG_BODIES.values(), ids=FLAG_BODIES.keys())
def test_a_guard_on_a_path_derived_local_is_unknown(body):
    res = run(_mw(body), root="w")
    assert {r.auth.state for r in res.routes} == {"unknown"}
    assert res.app.guards


AUTHJS_FLAG = """import { auth } from '@/auth'
import { NextResponse } from 'next/server'
const protectedRoutes = ['/dashboard', '/api/admin']
export default auth((req) => {
  const isProtected = protectedRoutes.some((p) => req.nextUrl.pathname.startsWith(p))
  if (isProtected && !req.auth) {
    return NextResponse.redirect(new URL('/login', req.nextUrl))
  }
  return NextResponse.next()
})
"""
WITHAUTH_FLAG = """import { withAuth } from 'next-auth/middleware'
import { NextResponse } from 'next/server'
const protectedRoutes = ['/dashboard', '/api/admin']
export default withAuth(function middleware(req) {
  const path = req.nextUrl.pathname
  const isProtected = protectedRoutes.includes(path)
  if (isProtected && !req.nextauth.token) {
    return NextResponse.redirect(new URL('/login', req.url))
  }
  return NextResponse.next()
})
"""
DOCS_GUIDE = """import { NextRequest, NextResponse } from 'next/server'
import { decrypt } from '@/app/lib/session'
import { cookies } from 'next/headers'

const protectedRoutes = ['/dashboard']
const publicRoutes = ['/login', '/signup', '/']

export default async function middleware(req: NextRequest) {
  const path = req.nextUrl.pathname
  const isProtectedRoute = protectedRoutes.includes(path)
  const isPublicRoute = publicRoutes.includes(path)

  const cookie = (await cookies()).get('session')?.value
  const session = await decrypt(cookie)

  if (isProtectedRoute && !session?.userId) {
    return NextResponse.redirect(new URL('/login', req.nextUrl))
  }

  if (
    isPublicRoute &&
    session?.userId &&
    !req.nextUrl.pathname.startsWith('/dashboard')
  ) {
    return NextResponse.redirect(new URL('/dashboard', req.nextUrl))
  }

  return NextResponse.next()
}
"""
DOCS_MATCHER = "export const config = {\n  matcher: ['/((?!api|_next/static|_next/image|.*\\\\.png$).*)'],\n}\n"
SUPABASE_SSR = """import { NextResponse } from 'next/server'
import { createServerClient } from '@supabase/ssr'
export async function middleware(request) {
  let supabaseResponse = NextResponse.next({ request })
  const supabase = createServerClient(URL, KEY, {
    cookies: {
      getAll() { return request.cookies.getAll() },
      setAll(cookiesToSet) {
        cookiesToSet.forEach(({ name, value }) => request.cookies.set(name, value))
        supabaseResponse = NextResponse.next({ request })
      },
    },
  })
  const { data: { user } } = await supabase.auth.getUser()
  if (!user && !request.nextUrl.pathname.startsWith('/login') && !request.nextUrl.pathname.startsWith('/auth')) {
    const url = request.nextUrl.clone()
    url.pathname = '/login'
    return NextResponse.redirect(url)
  }
  return supabaseResponse
}
"""
SUPABASE_MATCHER = (
    "export const config = { matcher: ['/((?!_next/static|_next/image|favicon.ico).*)'] }\n"
)
FLAG_FILES = {
    "authjs_wrapper": AUTHJS_FLAG,
    "withauth_wrapper": WITHAUTH_FLAG,
    "docs_guide_no_matcher": DOCS_GUIDE,
    "docs_guide_regex_matcher": DOCS_GUIDE + DOCS_MATCHER,
    "supabase_ssr": SUPABASE_SSR,
    "supabase_ssr_matcher": SUPABASE_SSR + SUPABASE_MATCHER,
}


@pytest.mark.parametrize("text", FLAG_FILES.values(), ids=FLAG_FILES.keys())
def test_flag_middleware_templates_are_unknown(text):
    res = run({"w/middleware.ts": text, **MW_ROUTES}, root="w")
    assert {r.auth.state for r in res.routes} == {"unknown"}


GLOBAL_BODIES = {
    "login_url_local": (
        "  const loginUrl = new URL('/login', req.url)\n  const token = await getToken({ req })\n"
        "  if (!token) return NextResponse.redirect(loginUrl)\n"
    ),
    "next_param_local": (
        "  const next = req.nextUrl.pathname;\n  const token = await getToken({ req });\n"
        "  if (!token) return NextResponse.redirect(new URL('/login?next=' + next, req.url));\n"
    ),
    "no_semicolons": (
        "  const token = await getToken({ req })\n"
        "  const isProtected = PROTECTED.includes(req.nextUrl.pathname)\n"
        "  if (!token) return NextResponse.redirect(new URL('/login', req.url))\n"
    ),
    "clone_in_block": (
        "  const token = await getToken({ req });\n  if (!token) {\n"
        "    const url = req.nextUrl.clone();\n    url.pathname = '/login';\n"
        "    return NextResponse.redirect(url);\n  }\n"
    ),
}


@pytest.mark.parametrize("body", GLOBAL_BODIES.values(), ids=GLOBAL_BODIES.keys())
def test_path_locals_off_the_guard_condition_keep_it_global(body):
    res = run(_mw(body), root="w")
    assert {r.auth.state for r in res.routes} == {"global"}


def test_a_token_read_only_under_a_prefix_keeps_the_prefix_and_the_rest_unknown():
    # `token` is set under the prefix, the rejection that reads it runs for every path
    body = (
        "  let token = null;\n"
        "  if (req.nextUrl.pathname.startsWith('/api/admin')) { token = await getToken({ req }); }\n"
        "  if (!token) " + _REDIRECT + "\n"
    )
    assert _states(run(_mw(body), root="w")) == [
        ("/api/admin/x", "global"),
        ("/api/items", "unknown"),
        ("/api/orders", "unknown"),
    ]


def test_an_exact_const_copy_of_the_path_carries_a_literal_prefix():
    def body(copy):
        return (
            f"  {copy};\n  if (p.startsWith('/api/admin')) {{\n"
            "    const token = await getToken({ req });\n"
            "    if (!token) " + _REDIRECT + "\n  }\n"
        )

    assert _states(run(_mw(body("const p = req.nextUrl.pathname")), root="w")) == [
        ("/api/admin/x", "global"),
        ("/api/items", "none"),
        ("/api/orders", "none"),
    ]
    # a lowered copy, a `let` and a destructured alias derive from the path but are not
    # read as the path itself: the prefix is unknown
    for copy in (
        "const p = req.nextUrl.pathname.toLowerCase()",
        "let p = req.nextUrl.pathname",
        "const { pathname: p } = req.nextUrl",
    ):
        assert {r.auth.state for r in run(_mw(body(copy)), root="w").routes} == {"unknown"}, copy


def test_a_literal_prefix_guard_next_to_path_locals_keeps_its_prefix():
    body = (
        "  const path = req.nextUrl.pathname;\n"
        "  if (req.nextUrl.pathname.startsWith('/api/admin')) {\n"
        "    const token = await getToken({ req });\n"
        "    if (!token) " + _REDIRECT + "\n  }\n"
    )
    assert _states(run(_mw(body), root="w")) == [
        ("/api/admin/x", "global"),
        ("/api/items", "none"),
        ("/api/orders", "none"),
    ]


def test_path_locals_past_the_cap_make_every_scope_unknown():
    many = "".join(f"  const p{i} = req.nextUrl.pathname + '{i}';\n" for i in range(64))
    res = run(_mw(many + GUARD), root="w")
    assert {r.auth.state for r in res.routes} == {"global"}  # 64 locals: at the cap
    many += "  const p64 = req.nextUrl.pathname;\n"
    res = run(_mw(many + GUARD), root="w")
    assert {r.auth.state for r in res.routes} == {"unknown"}


def test_chained_path_locals_stay_bounded():
    chain = "  const p0 = req.nextUrl.pathname;\n" + "".join(
        f"  const p{i} = p{i - 1};\n" for i in range(1, 20_000)
    )
    started = time.monotonic()
    res = run(_mw(chain + GUARD), root="w")
    assert time.monotonic() - started < 2
    assert {r.auth.state for r in res.routes} == {"unknown"}
