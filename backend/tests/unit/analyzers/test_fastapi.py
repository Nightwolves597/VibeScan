import time

import pytest

from app.analyzers.corpus import Corpus
from app.analyzers.detect import AppRoot
from app.analyzers.guards import Edge
from app.analyzers.routes import fastapi as fastapi_mod
from app.analyzers.routes.fastapi import adapt

SRC = """\
from fastapi import APIRouter, Depends, FastAPI
from fastapi.middleware.cors import CORSMiddleware
from slowapi import Limiter
from .routers import users

app = FastAPI(debug=True, dependencies=[])
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=True)
limiter = Limiter(key_func=lambda r: "x")
admin = APIRouter(prefix="/admin", dependencies=[Depends(get_current_user)])


@app.post("/token")
@limiter.limit("5/minute")
async def token(request: Request):
    return await request.form()


@app.delete("/orders/{order_id}")
def delete_order(order_id: str, user=Depends(require_user)):
    return {}


@admin.get("/stats")
def stats():
    return {}


@app.websocket("/ws")
async def ws(socket):
    pass


app.include_router(admin)
app.include_router(users.router, prefix="/users")
app.mount("/static", StaticFiles(directory="."))
uvicorn.run(app, host="0.0.0.0")
"""
USERS = "from fastapi import APIRouter\n\nrouter = APIRouter()\n\n@router.get('/{uid}')\ndef get_user(uid: int):\n    pass\n"


def run(files):
    return adapt(AppRoot("fastapi", "svc", "svc/main.py", 6), Corpus.from_texts(files), Edge())


def test_routes_prefixes_and_states():
    res = run({"svc/main.py": SRC, "svc/routers/users.py": USERS})
    got = sorted(
        (r.file, r.line, r.methods, r.path, r.kind, r.auth.state, r.rate_limit.state, r.confidence)
        for r in res.routes
    )
    assert got == [
        ("svc/main.py", 12, ["POST"], "/token", "route", "none", "route", "high"),
        ("svc/main.py", 18, ["DELETE"], "/orders/:order_id", "route", "explicit", "none", "high"),
        ("svc/main.py", 23, ["GET"], "/admin/stats", "route", "explicit", "none", "high"),
        ("svc/main.py", 28, ["GET"], "/ws", "websocket", "none", "none", "high"),
        ("svc/routers/users.py", 5, ["GET"], "/users/:uid", "route", "none", "none", "medium"),
    ]
    assert next(r for r in res.routes if r.path == "/token").body == ["form"]
    assert sorted(
        (
            s.kind,
            s.line,
            s.data.get("mode") or s.data.get("source") or s.data.get("reason") or s.data.get("lib"),
        )
        for s in res.sites
    ) == [
        ("bind_all", 36, None),
        ("cors", 7, "reflect"),
        ("debug", 6, "ctor"),
        ("limiter_import", 3, "slowapi"),
        ("static", 35, "root_dir"),
    ]


@pytest.mark.parametrize(
    "guard",
    [
        "app = FastAPI(dependencies=[Depends(get_current_user)])\n",
        "app = FastAPI()\napp.add_middleware(AuthenticationMiddleware, backend=B())\n",
        "app = FastAPI()\n@app.middleware('http')\nasync def gate(request, call_next):\n"
        "    if not request.headers.get('Authorization'):\n        return JSONResponse({}, status_code=401)\n"
        "    return await call_next(request)\n",
    ],
)
def test_global_guards(guard):
    src = (
        "from fastapi import FastAPI, Depends\n"
        + guard
        + "@app.post('/items')\ndef items():\n    pass\n"
    )
    assert [r.auth.state for r in run({"svc/main.py": src}).routes] == ["global"]


TWO_APPS_MAIN = """\
from fastapi import APIRouter, FastAPI
from .admin import admin_app

app = FastAPI()
app.mount("/admin", admin_app)
orphan = APIRouter()


@app.delete("/orders/{i}")
def delete_order(i: str):
    pass


@orphan.post("/loose")
def loose():
    pass
"""


@pytest.mark.parametrize(
    "guard",
    [
        "admin_app = FastAPI(dependencies=[Depends(require_admin)])\n",
        "admin_app = FastAPI(dependencies=GUARDS)\n",
        "admin_app = FastAPI()\nadmin_app.add_middleware(AuthenticationMiddleware, backend=B())\n",
        "admin_app = FastAPI()\n@admin_app.middleware('http')\nasync def gate(request, call_next):\n"
        "    if not request.headers.get('Authorization'):\n"
        "        return JSONResponse({}, status_code=401)\n"
        "    return await call_next(request)\n",
    ],
)
def test_app_guards_cover_only_their_own_app(guard):
    admin = (
        "from fastapi import Depends, FastAPI\n"
        + guard
        + "@admin_app.post('/purge')\ndef purge():\n    pass\n"
    )
    res = run({"svc/main.py": TWO_APPS_MAIN, "svc/admin.py": admin})
    states = {r.path: r.auth.state for r in res.routes}
    covered = "unknown" if "GUARDS" in guard else "global"
    # The unguarded app's DELETE is unauthenticated; an unmounted router may belong to
    # either app, so it is unknown rather than covered.
    assert states == {"/orders/:i": "none", "/purge": covered, "/loose": "unknown"}
    assert len(res.app.guards) == (0 if "GUARDS" in guard else 1)


def test_global_limit_covers_only_the_app_with_the_middleware():
    main = """\
from fastapi import FastAPI
from slowapi import Limiter
from slowapi.middleware import SlowAPIMiddleware

limiter = Limiter(key_func=lambda r: "x", default_limits=["100/hour"])
app = FastAPI()
app.add_middleware(SlowAPIMiddleware)
other = FastAPI()


@app.post("/a")
def a():
    pass


@other.post("/b")
def b():
    pass
"""
    res = run({"svc/main.py": main})
    assert {r.path: r.rate_limit.state for r in res.routes} == {"/a": "global", "/b": "none"}
    assert [e.marker for e in res.app.limiters] == ["SlowAPIMiddleware", "Limiter(default_limits)"]


SHARED_ORDERS = (
    "from fastapi import APIRouter, Depends\n\nrouter = APIRouter()\n\n"
    "@router.delete('/orders/{i}')\ndef delete_order(i: str):\n    pass\n"
)


@pytest.mark.parametrize("guarded_file", ["svc/admin.py", "svc/zz.py"])
def test_router_shared_by_a_guarded_and_an_unguarded_app_keeps_the_weakest_states(guarded_file):
    # The production app serves the DELETE with no auth and no limit; a second, guarded and
    # rate-limited app including the same router must not hide that, whichever sorts first.
    main = "from fastapi import FastAPI\nfrom .orders import router\n\napp = FastAPI()\napp.include_router(router)\n"
    guarded = (
        "from fastapi import Depends, FastAPI\nfrom slowapi import Limiter\n"
        "from slowapi.middleware import SlowAPIMiddleware\nfrom .orders import router\n\n"
        "limiter = Limiter(key_func=lambda r: 'x', default_limits=['9/hour'])\n"
        "admin_app = FastAPI(dependencies=[Depends(require_admin)])\n"
        "admin_app.add_middleware(SlowAPIMiddleware)\nadmin_app.include_router(router)\n"
    )
    res = run({"svc/main.py": main, "svc/orders.py": SHARED_ORDERS, guarded_file: guarded})
    got = [(r.path, r.auth.state, r.rate_limit.state, r.auth.evidence) for r in res.routes]
    assert got == [("/orders/:i", "none", "none", [])]
    assert "limiter_unapplied" in res.routes[0].markers


def test_scheme_instances_and_heuristic_names_and_unresolved_routers():
    src = (
        "from fastapi import FastAPI, Depends\nfrom fastapi.security import HTTPBearer\nfrom x import r\n"
        "bearer = HTTPBearer()\napp = FastAPI()\n@app.post('/a')\ndef a(t=Depends(bearer)):\n    pass\n"
        "@app.post('/b')\ndef b(u=Depends(load_session_user)):\n    pass\n@app.post('/c')\ndef c(db=Depends(get_db)):\n    pass\n"
        "app.include_router(r, prefix=P)\n"
    )
    assert {r.path: r.auth.state for r in run({"svc/main.py": src}).routes} == {
        "/a": "explicit",
        "/b": "heuristic",
        "/c": "none",
    }


MOUNTS = """\
from typing import Annotated
from fastapi import APIRouter, Depends, FastAPI
from .deps import get_current_user

CurrentUser = Annotated[dict, Depends(get_current_user)]
app = FastAPI()
api = APIRouter(prefix="/api")
v1 = APIRouter(prefix="/v1")
lost = APIRouter(prefix="/lost")
dyn = APIRouter()


@v1.api_route("/items", methods=["put", "POST"])
def items(user: CurrentUser):
    pass


@v1.get("/open")
def open_():
    pass


@lost.post("/x")
def x(user: Annotated[dict, Depends(verify_token)]):
    pass


@dyn.get("/d")
def d():
    pass


def listing():
    pass


api.include_router(v1, dependencies=[Depends(require_admin)])
app.include_router(api)
app.include_router(dyn, prefix=PREFIX)
app.add_api_route("/list", listing)
"""


def test_nested_includes_annotated_aliases_unmounted_and_unknown_prefixes():
    res = run({"svc/main.py": MOUNTS, "svc/deps.py": "def get_current_user():\n    pass\n"})
    got = {
        r.path: (
            r.methods,
            r.path_status,
            r.auth.state,
            [e.scope for e in r.auth.evidence],
            r.confidence,
        )
        for r in res.routes
    }
    assert got == {
        "/api/v1/items": (["POST", "PUT"], "resolved", "explicit", ["route", "router"], "high"),
        "/api/v1/open": (["GET"], "resolved", "explicit", ["router"], "high"),
        "/lost/x": (["POST"], "unmounted", "explicit", ["route"], "low"),
        "…/d": (["GET"], "prefix_unknown", "none", [], "low"),
        "/list": (["GET"], "resolved", "none", [], "high"),
    }
    assert next(r for r in res.routes if r.path == "/list").handler == "listing"


def test_session_middleware_sites_and_ctor_middleware_list():
    src = (
        "from fastapi import FastAPI\nfrom starlette.middleware import Middleware\n"
        "app = FastAPI(middleware=[Middleware(CORSMiddleware, allow_origins=['*'])])\n"
        "app.add_middleware(SessionMiddleware, secret_key='k',\n    https_only=False, max_age=60 * 60 * 24 * 90)\n"
        "app.add_middleware(SessionMiddleware, secret_key='k')\n"
    )
    sites = sorted((s.kind, s.line, s.data) for s in run({"svc/main.py": src}).sites)
    absent = {
        "setting": "https_only",
        "value": None,
        "expected": True,
        "line": 6,
        "explicit": False,
    }
    explicit = {
        "setting": "https_only",
        "value": False,
        "expected": True,
        "line": 5,
        "explicit": True,
    }
    assert sites == [
        ("cookie_config", 5, {"lib": "starlette", "settings": [explicit], "dev": False}),
        ("cookie_config", 6, {"lib": "starlette", "settings": [absent], "dev": False}),
        ("cors", 3, {"mode": "star", "credentials": False}),
        ("session_lifetime", 5, {"setting": "max_age", "seconds": 7_776_000}),
    ]


LIMITS = """\
from fastapi import APIRouter, Depends, FastAPI
from fastapi_limiter.depends import RateLimiter
from slowapi import Limiter
from slowapi.middleware import SlowAPIMiddleware

limiter = Limiter(key_func=k, default_limits=["100/hour"])
app = FastAPI()
app.add_middleware(SlowAPIMiddleware)
slow = APIRouter(dependencies=[Depends(RateLimiter(times=5, seconds=60))])


@app.post("/login", dependencies=[Depends(RateLimiter(times=2, seconds=5))])
def login():
    pass


@app.get("/health")
@limiter.exempt
def health():
    pass


@app.post("/signup")
def signup():
    pass


@slow.post("/reset")
def reset():
    pass


app.include_router(slow)
"""


def test_limiters_route_router_global_and_exempt():
    res = run({"svc/main.py": LIMITS})
    assert {r.path: r.rate_limit.state for r in res.routes} == {
        "/login": "route",
        "/health": "exempt",
        "/signup": "global",
        "/reset": "router",
    }
    assert [e.marker for e in res.app.limiters] == ["SlowAPIMiddleware", "Limiter(default_limits)"]
    assert sorted((s.kind, s.line, s.data["lib"]) for s in res.sites) == [
        ("limiter_import", 2, "fastapi_limiter"),
        ("limiter_import", 3, "slowapi"),
    ]
    assert all("limiter_unapplied" not in r.markers for r in res.routes)
    unapplied = LIMITS.replace(', default_limits=["100/hour"]', "")
    signup = next(r for r in run({"svc/main.py": unapplied}).routes if r.path == "/signup")
    assert signup.rate_limit.state == "none" and signup.markers == {"limiter_unapplied"}


BODIES = """\
from fastapi import Depends, FastAPI, File, Form, Request, UploadFile
from fastapi.security import OAuth2PasswordRequestForm
from pydantic import BaseModel
import stripe


class Base(BaseModel):
    email: str


class Login(Base):
    password: str


app = FastAPI()


@app.post("/session")
def session(body: Login):
    pass


@app.post("/token")
def token(form: OAuth2PasswordRequestForm = Depends()):
    pass


@app.post("/upload")
def upload(f: UploadFile = File(...), note: str = Form("")):
    pass


@app.post("/webhooks/stripe")
async def hook(request: Request):
    payload = await request.body()
    return stripe.Webhook.construct_event(payload, request.headers["Stripe-Signature"], "s")


@app.post("/raw")
async def raw(req: Request):
    return await req.json()
"""


def test_body_kinds_password_reads_and_signature_markers():
    res = {r.path: r for r in run({"svc/main.py": BODIES}).routes}
    assert {
        p: (r.body, sorted(r.markers), r.login_handler, r.auth.state) for p, r in res.items()
    } == {
        "/session": (["json"], ["reads_password"], True, "none"),
        "/token": (["form"], ["reads_password"], True, "none"),
        "/upload": (["form", "multipart"], [], False, "none"),
        "/webhooks/stripe": (["raw"], ["webhook_signature"], False, "none"),
        "/raw": (["json"], [], False, "none"),
    }


def test_middleware_class_guard_and_nested_app_roots_are_excluded():
    main = (
        "from fastapi import FastAPI\nfrom .mw import Gate\napp = FastAPI()\napp.add_middleware(Gate)\n"
        "@app.post('/items')\ndef items():\n    pass\n"
    )
    mw = (
        "class Gate(BaseHTTPMiddleware):\n    async def dispatch(self, request, call_next):\n"
        "        raise HTTPException(status_code=403)\n"
    )
    other = "from fastapi import FastAPI\nother = FastAPI()\n@other.get('/elsewhere')\ndef e():\n    pass\n"
    res = run({"svc/main.py": main, "svc/mw.py": mw, "svc/sub/main.py": other})
    assert [(r.path, r.auth.state) for r in res.routes] == [("/items", "global")]
    assert [e.marker for e in res.app.guards] == ["middleware:Gate"]


def _chain(bases_per_class: int, classes: int = 5) -> str:
    """``M0(BaseModel)`` declares ``password``; each later class repeats the previous one
    ``bases_per_class`` times as its bases."""
    lines = ["from pydantic import BaseModel", "", "class M0(BaseModel):", "    password: str", ""]
    for i in range(1, classes):
        bases = ", ".join([f"M{i - 1}"] * bases_per_class)
        lines += [f"class M{i}({bases}):", "    note: str", ""]
    return "\n".join(lines) + "\n"


def test_repeated_model_bases_are_walked_once_and_still_find_the_password():
    # A 5-class chain, 80 repeated bases per class: before the memo the walk from M4 cost
    # 80**4 base lookups (the review's probe: 32.62 s for this 1.8 KB file).
    src = (
        "from fastapi import FastAPI\nfrom .models import M3, M4\napp = FastAPI()\n"
        "@app.post('/signup')\ndef signup(body: M3):\n    pass\n"
        "@app.post('/deep')\ndef deep(body: M4):\n    pass\n"
    )
    files = {"svc/main.py": src, "svc/models.py": _chain(80)}
    start = time.perf_counter()
    res = run(files)
    assert time.perf_counter() - start < 2
    route = next(r for r in res.routes if r.path == "/signup")
    assert (route.body, sorted(route.markers)) == (["json"], ["reads_password"])


def test_many_classes_with_repeated_bases_and_many_routes_stay_fast():
    # 60 classes x 20 repeated bases behind 200 routes: each class is resolved once per depth.
    lines = ["from pydantic import BaseModel", "", "class C0(BaseModel):", "    password: str", ""]
    for i in range(1, 60):
        bases = ", ".join(f"C{max(0, i - 1 - (k % 3))}" for k in range(20))
        lines += [f"class C{i}({bases}, BaseModel):", "    x: int", ""]
    lines += ["from fastapi import FastAPI", "app = FastAPI()", ""]
    for r in range(200):
        lines += [
            f"@app.post('/r{r}')",
            f"def r{r}(body: C{59 - r % 3}, other: C{58}):",
            "    pass",
            "",
        ]
    start = time.perf_counter()
    res = run({"svc/main.py": "\n".join(lines) + "\n"})
    assert time.perf_counter() - start < 2
    assert len(res.routes) == 200
    assert all(r.body == ["json"] for r in res.routes)


def test_distinct_model_bases_beyond_the_cap_are_not_followed():
    cap = fastapi_mod._BASES_MAX
    names = [f"Mixin{i}" for i in range(cap)]
    mixins = "".join(f"class {n}:\n    pass\n" for n in names)

    def body_route(bases: list[str]):
        src = (
            "from pydantic import BaseModel\n"
            + mixins
            + f"class Body({', '.join(bases)}):\n    password: str\n"
            "from fastapi import FastAPI\napp = FastAPI()\n"
            "@app.post('/x')\ndef x(body: Body):\n    pass\n"
        )
        route = run({"svc/main.py": src}).routes[0]
        return route.body, sorted(route.markers)

    # The model base is the cap-th distinct base (repeats do not count): followed.
    within = [*names[: cap - 1], names[0], names[1], "BaseModel"]
    assert body_route(within) == (["json"], ["reads_password"])
    # Past the cap the class is not a model we can see (no false body, no false password).
    assert body_route([*names, "BaseModel"]) == ([], [])


PATH_GATES = {
    "startswith_and": (
        "    if request.url.path.startswith('/admin') and not request.headers.get('Authorization'):\n"
        "        return JSONResponse({}, status_code=401)\n"
    ),
    "nested_if": (
        "    if request.url.path.startswith('/admin'):\n"
        "        if not request.cookies.get('session'):\n"
        "            return JSONResponse({}, status_code=401)\n"
    ),
    "aliased_path": (
        "    path = request.url.path\n"
        "    if path.startswith('/admin') and not request.cookies.get('session'):\n"
        "        raise HTTPException(status_code=403)\n"
    ),
    "allowlist_then_guard": (
        "    if request.url.path in ('/health', '/login'):\n"
        "        return await call_next(request)\n"
        "    if not request.cookies.get('session'):\n"
        "        return JSONResponse({}, status_code=401)\n"
    ),
    "else_of_path_if": (
        "    if request.url.path == '/health':\n"
        "        pass\n"
        "    else:\n"
        "        if not request.cookies.get('session'):\n"
        "            return Response(status_code=401)\n"
    ),
    "scope_path": (
        "    if request.scope['path'].startswith('/admin') and not request.cookies.get('s'):\n"
        "        return Response(status_code=status.HTTP_401_UNAUTHORIZED)\n"
    ),
    "header_read_up_front": (
        "    token = request.headers.get('Authorization')\n"
        "    if request.url.path.startswith('/admin') and not token:\n"
        "        return JSONResponse({}, status_code=401)\n"
    ),
}


@pytest.mark.parametrize("gate", sorted(PATH_GATES))
def test_http_middleware_rejecting_only_on_some_paths_is_unknown(gate):
    src = (
        "from fastapi import FastAPI\napp = FastAPI()\n"
        "@app.middleware('http')\nasync def gate(request, call_next):\n"
        + PATH_GATES[gate]
        + "    return await call_next(request)\n"
        "@app.post('/a')\ndef a():\n    pass\n@app.delete('/b')\ndef b():\n    pass\n"
        "@app.get('/admin/x')\ndef x(user=Depends(get_current_user)):\n    pass\n"
    )
    res = run({"svc/main.py": src})
    assert {r.path: r.auth.state for r in res.routes} == {
        "/a": "unknown",
        "/b": "unknown",
        "/admin/x": "explicit",
    }
    assert res.app.guards == []


def test_class_middleware_rejecting_only_on_some_paths_is_unknown():
    main = (
        "from fastapi import FastAPI\nfrom .mw import Gate\napp = FastAPI()\napp.add_middleware(Gate)\n"
        "@app.post('/items')\ndef items():\n    pass\n"
    )
    mw = (
        "class Gate(BaseHTTPMiddleware):\n    async def dispatch(self, request, call_next):\n"
        "        if request.url.path.startswith('/admin'):\n"
        "            raise HTTPException(status_code=403)\n"
        "        return await call_next(request)\n"
    )
    res = run({"svc/main.py": main, "svc/mw.py": mw})
    assert [(r.path, r.auth.state) for r in res.routes] == [("/items", "unknown")]
    assert res.app.guards == []


@pytest.mark.parametrize(
    "body",
    [
        # A path branch after the rejection, or one that does not exit, leaves the guard app-wide.
        "    if not request.cookies.get('session'):\n"
        "        return JSONResponse({}, status_code=401)\n"
        "    if request.url.path.startswith('/static'):\n"
        "        return await call_next(request)\n",
        "    if request.url.path.startswith('/api'):\n"
        "        log(request.url.path)\n"
        "    if not request.headers.get('Authorization'):\n"
        "        return JSONResponse({}, status_code=401)\n",
        # One unconditional rejection guards every path, whatever else is path-scoped.
        "    if request.url.path.startswith('/admin') and not is_admin(request):\n"
        "        return JSONResponse({}, status_code=403)\n"
        "    if not request.cookies.get('session'):\n"
        "        return JSONResponse({}, status_code=401)\n",
    ],
)
def test_http_middleware_with_an_unconditional_rejection_stays_global(body):
    src = (
        "from fastapi import FastAPI\napp = FastAPI()\n"
        "@app.middleware('http')\nasync def gate(request, call_next):\n"
        + body
        + "    return await call_next(request)\n"
        "@app.post('/a')\ndef a():\n    pass\n"
    )
    res = run({"svc/main.py": src})
    assert [r.auth.state for r in res.routes] == ["global"]
    assert [e.marker for e in res.app.guards] == ["middleware:gate"]


def test_path_condition_scan_is_bounded_on_a_deep_middleware():
    # 90 nested path ifs and 2,000 sibling statements: one linear pass, no recursion.
    nested = (
        "".join("    " * (i + 1) + f"if request.url.path != '/p{i}':\n" for i in range(90))
        + "    " * 91
        + "return JSONResponse({}, status_code=401)\n"
    )
    siblings = "".join(f"    v{i} = request.headers.get('x{i}')\n" for i in range(2000))
    src = (
        "from fastapi import FastAPI\napp = FastAPI()\n"
        "@app.middleware('http')\nasync def gate(request, call_next):\n"
        + siblings
        + nested
        + "    return await call_next(request)\n"
        "@app.post('/a')\ndef a():\n    pass\n"
    )
    start = time.perf_counter()
    res = run({"svc/main.py": src})
    assert time.perf_counter() - start < 2
    assert [r.auth.state for r in res.routes] == ["unknown"]


def test_a_middleware_body_past_the_node_cap_is_unknown(monkeypatch):
    src = (
        "from fastapi import FastAPI\napp = FastAPI()\n"
        "@app.middleware('http')\nasync def gate(request, call_next):\n"
        + "".join(f"    v{i} = {i}\n" for i in range(40))
        + "    if not request.cookies.get('session'):\n"
        "        return JSONResponse({}, status_code=401)\n"
        "    return await call_next(request)\n"
        "@app.post('/a')\ndef a():\n    pass\n"
    )
    assert [r.auth.state for r in run({"svc/main.py": src}).routes] == ["global"]
    monkeypatch.setattr(fastapi_mod, "_GATE_NODES_MAX", 100)
    assert [r.auth.state for r in run({"svc/main.py": src}).routes] == ["unknown"]
