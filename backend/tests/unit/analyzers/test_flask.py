import time

import pytest

from app.analyzers.analyze import analyze
from app.analyzers.corpus import Corpus
from app.analyzers.detect import AppRoot
from app.analyzers.guards import Edge
from app.analyzers.model import Manifest, ManifestFile
from app.analyzers.routes import flask as flask_adapter
from app.analyzers.routes.flask import adapt

SRC = """\
from flask import Blueprint, Flask, abort, request, session
from flask_limiter import Limiter
from flask_login import login_required
from .api import api_bp

app = Flask(__name__)
limiter = Limiter(app=app)
bp = Blueprint("admin", __name__, url_prefix="/admin")
app.config["SESSION_COOKIE_SECURE"] = False
app.config["MAX_CONTENT_LENGTH"] = 1024


@app.route("/login", methods=["POST"])
@limiter.limit("5 per minute")
def login():
    return check_password(request.form["password"])


@app.post("/signup")
def signup():
    return request.json


@bp.get("/users/<int:uid>")
@login_required
def user(uid):
    return ""


@app.route("/me")
def me():
    if not session.get("user"):
        abort(401)
    return ""


app.register_blueprint(bp)
app.register_blueprint(api_bp, url_prefix="/api")

if __name__ == "__main__":
    app.run(host="0.0.0.0", debug=True)
"""


def run(files, root="."):
    c = Corpus.from_texts(files)
    entry = next(r for r in sorted(files) if "Flask(" in files[r])
    line = files[entry][: files[entry].index("Flask(")].count("\n") + 1
    return adapt(AppRoot("flask", root, entry, line), c, Edge())


def test_routes_states_and_lines():
    res = run({"app.py": SRC})
    got = sorted(
        (r.line, r.handler_line, r.methods, r.path, r.auth.state, r.rate_limit.state)
        for r in res.routes
    )
    assert got == [
        (13, 15, ["POST"], "/login", "none", "route"),
        (19, 20, ["POST"], "/signup", "none", "none"),
        (24, 26, ["GET"], "/admin/users/:uid", "explicit", "none"),
        (30, 31, ["GET"], "/me", "heuristic", "none"),
    ]
    login = next(r for r in res.routes if r.path == "/login")
    assert login.login_handler and login.markers == {"reads_password"} and login.body == ["form"]
    assert login.body_limit == "1024" and login.classes == ["login"] and login.confidence == "high"
    signup = next(r for r in res.routes if r.path == "/signup")
    assert signup.markers == {"limiter_unapplied"} and signup.body == ["json"]
    assert [(s.kind, s.line) for s in sorted(res.sites, key=lambda s: (s.line, s.kind))] == [
        ("limiter_import", 2),
        ("cookie_config", 9),
        ("bind_all", 41),
        ("debug", 41),
    ]
    debug = next(s for s in res.sites if s.kind == "debug")
    assert debug.data == {"value": True, "binds_all": True, "source": "run"}
    cfg = next(s for s in res.sites if s.kind == "cookie_config")
    assert cfg.data["settings"] == [
        {
            "setting": "SESSION_COOKIE_SECURE",
            "value": False,
            "expected": True,
            "line": 9,
            "explicit": True,
        }
    ]
    assert res.app.entry_line == 6 and res.app.routes == 4


GUARD = """\
from flask import Flask, abort, request, session

app = Flask(__name__)


@app.before_request
def require_login():
    if request.endpoint in ("login", "health"):
        return None
    if not session.get("user"):
        abort(401)


@app.post("/login")
def login():
    return ""


@app.delete("/items/<int:i>")
def drop(i):
    return ""
"""


def test_before_request_guard_with_an_endpoint_allowlist_protects_every_route():
    res = run({"app.py": GUARD})
    states = {r.path: (r.auth.state, [e.marker for e in r.auth.evidence]) for r in res.routes}
    assert states == {
        "/login": ("none", []),
        "/items/:i": ("global", ["before_request:require_login"]),
    }
    unreadable = GUARD.replace('("login", "health")', "PUBLIC_ENDPOINTS")
    assert {r.auth.state for r in run({"app.py": unreadable}).routes} == {"unknown"}


def test_prefixes_mounts_method_views_and_parse_failures():
    files = {
        "app.py": "from flask import Flask\nfrom views import shop, Items\napp = Flask(__name__)\n"
        "app.register_blueprint(shop, url_prefix=PREFIX)\n"
        "app.add_url_rule('/items', view_func=Items.as_view('items'))\n",
        "views.py": "from flask import Blueprint\nfrom flask.views import MethodView\n"
        "shop = Blueprint('shop', __name__)\n"
        "lost = Blueprint('lost', __name__)\n@shop.post('/cart')\ndef cart():\n    pass\n"
        "@lost.get('/x')\ndef x():\n    pass\nclass Items(MethodView):\n    def get(self):\n"
        "        pass\n"
        "    def post(self):\n        pass\n",
        "broken.py": "from app import app\n@app.get('/gone')\ndef gone(:\n",
    }
    got = {r.path: (r.methods, r.path_status, r.confidence) for r in run(files).routes}
    assert got == {
        "…/cart": (["POST"], "prefix_unknown", "low"),
        "/x": (["GET"], "unmounted", "low"),
        "/items": (["GET", "POST"], "resolved", "high"),
    }


def test_session_check_heuristic_needs_an_abort_inside_the_check():
    src = (
        "from flask import Flask, session, abort\napp = Flask(__name__)\n@app.get('/a')\ndef a():\n"
        "    if not session.get('token'):\n        abort(401)\n    return ''\n@app.get('/b')\ndef b():\n"
        "    x = session.get('token')\n    return x\n"
    )
    assert {r.path: r.auth.state for r in run({"app.py": src}).routes} == {
        "/a": "heuristic",
        "/b": "none",
    }


FACTORY = {
    "pkg/__init__.py": """\
from datetime import timedelta
from flask import Flask
from flask_cors import CORS
from flask_limiter import Limiter
from flask_session import Session
from flask_wtf.csrf import CSRFProtect

csrf = CSRFProtect()
limiter = Limiter(key_func=None, default_limits=["100/hour"])


def create_app():
    app = Flask(__name__)
    app.config.from_object("pkg.settings.dev")
    app.config.update(PERMANENT_SESSION_LIFETIME=timedelta(days=90))
    csrf.init_app(app)
    limiter.init_app(app)
    Session(app)
    CORS(app, supports_credentials=True)
    from .auth import auth_bp
    app.register_blueprint(auth_bp, url_prefix="/auth")
    return app
""",
    "pkg/settings/__init__.py": "",
    "pkg/settings/dev.py": (
        "SESSION_COOKIE_HTTPONLY = False\nSESSION_COOKIE_SAMESITE = 'None'\nDEBUG = True\n"
    ),
    "pkg/auth.py": """\
from flask import Blueprint, request, session, make_response, jsonify
from . import csrf, limiter

auth_bp = Blueprint("auth", __name__)


@auth_bp.before_request
def need_token():
    if request.endpoint in ("auth.login",):
        return None
    if not request.headers.get("Authorization"):
        return jsonify(error="no"), 401


@auth_bp.post("/login")
@limiter.exempt
def login():
    data = request.get_json()
    session["uid"] = data["password"]
    resp = make_response("")
    resp.set_cookie("session_token", "x", secure=True)
    return resp


@auth_bp.post("/rotate")
@csrf.exempt
def rotate():
    session.clear()
    session["uid"] = 1
    return ""
""",
}


def test_factory_app_extensions_settings_module_and_blueprint_guard():
    c = Corpus.from_texts(FACTORY)
    res = adapt(AppRoot("flask", "pkg", "pkg/__init__.py", 13), c, Edge())
    got = {
        r.path: (r.auth.state, r.rate_limit.state, r.csrf.state, r.markers, r.confidence)
        for r in res.routes
    }
    assert got == {
        "/auth/login": (
            "none",
            "exempt",
            "protected",
            {"session_write", "reads_password"},
            "medium",
        ),
        "/auth/rotate": (
            "heuristic",
            "global",
            "exempt",
            {"session_write", "session_rotated"},
            "medium",
        ),
    }
    rotate = next(r for r in res.routes if r.path == "/auth/rotate")
    assert [(e.marker, e.scope) for e in rotate.auth.evidence] == [
        ("before_request:need_token", "router")
    ]
    assert res.app.csrf_global == "protected" and res.app.guards == []
    assert [e.marker for e in res.app.limiters] == ["Limiter(default_limits)"]
    sites = {(s.kind, s.file, s.line): s.data for s in res.sites}
    assert sites == {
        ("limiter_import", "pkg/__init__.py", 4): {"lib": "flask_limiter"},
        ("session_lifetime", "pkg/__init__.py", 15): {
            "setting": "PERMANENT_SESSION_LIFETIME",
            "seconds": 90 * 86_400,
        },
        ("cors", "pkg/__init__.py", 19): {"mode": "reflect", "credentials": True},
        ("set_cookie", "pkg/auth.py", 21): {"name": "session_token", "missing": ["HttpOnly"]},
        ("cookie_config", "pkg/settings/dev.py", 1): {
            "lib": "flask",
            "settings": [
                {
                    "setting": "SESSION_COOKIE_HTTPONLY",
                    "value": False,
                    "expected": True,
                    "line": 1,
                    "explicit": True,
                },
                {
                    "setting": "SESSION_COOKIE_SAMESITE",
                    "value": "None",
                    "expected": "Lax",
                    "line": 2,
                    "explicit": True,
                },
            ],
            "dev": True,
        },
        ("debug", "pkg/settings/dev.py", 3): {
            "value": True,
            "binds_all": False,
            "source": "config",
        },
    }


def test_csrf_states_bearer_handlers_and_session_writes_without_flask_session():
    src = (
        "from flask import Flask, request, session\napp = Flask(__name__)\n"
        "@app.post('/api/items')\ndef items():\n    return request.headers.get('Authorization')\n"
        "@app.post('/cart')\ndef cart():\n    session['cart'] = request.form['item']\n    return ''\n"
    )
    res = run({"app.py": src})
    got = {r.path: (r.csrf.state, r.auth.state, r.markers) for r in res.routes}
    assert got == {
        "/api/items": ("not_needed", "heuristic", set()),
        "/cart": ("unknown", "none", set()),
    }
    assert res.app.csrf_global == "unknown"
    off = src.replace(
        "app = Flask(__name__)\n", "app = Flask(__name__)\napp.config['WTF_CSRF_ENABLED'] = False\n"
    )
    res = run({"app.py": off})
    assert {r.csrf.state for r in res.routes} == {"off"} and res.app.csrf_global == "off"


def test_star_cors_debug_attribute_and_dev_block():
    src = (
        "from flask import Flask\nfrom flask_cors import CORS\nDEBUG = True\napp = Flask(__name__)\n"
        "CORS(app, origins='*')\napp.debug = True\nif DEBUG:\n"
        "    app.config['SESSION_COOKIE_SECURE'] = False\n"
        "app.run(host='::')\n"
    )
    res = run({"app.py": src})
    sites = sorted((s.kind, s.line, s.data) for s in res.sites if s.kind != "cookie_config")
    assert sites == [
        ("bind_all", 9, {"host": "::", "call": "app.run"}),
        ("cors", 5, {"mode": "star", "credentials": False}),
        ("debug", 6, {"value": True, "binds_all": True, "source": "attr"}),
    ]
    cfg = next(s for s in res.sites if s.kind == "cookie_config")
    assert cfg.line == 8 and cfg.data["dev"] is True


def test_dense_cyclic_mount_graphs_stay_bounded():
    many = "".join(f"b{i} = Blueprint('b{i}', __name__, url_prefix='/p{i}')\n" for i in range(40))
    mounts = "".join(
        f"b{i}.register_blueprint(b{j})\n" for i in range(40) for j in range(40) if i != j
    )
    src = "from flask import Blueprint, Flask\napp = Flask(__name__)\n" + many + mounts
    leaf = "@b39.get('/leaf')\ndef leaf():\n    pass\n"
    res = run({"app.py": src + leaf})
    assert [(r.path, r.path_status) for r in res.routes] == [("/p39/leaf", "unmounted")]
    res = run({"app.py": src + "app.register_blueprint(b0)\n" + leaf})
    paths = [r.path for r in res.routes]
    assert 1 <= len(paths) <= 8 and all(
        p.startswith("/p0/") and p.endswith("/p39/leaf") for p in paths
    )


def _count_entries(monkeypatch):
    """Count config entries the adapter builds (one per UPPER assignment it reads)."""
    calls = []
    entry = flask_adapter._Flask._entry

    def counting(*args):
        calls.append(args[1])
        return entry(*args)

    monkeypatch.setattr(flask_adapter._Flask, "_entry", staticmethod(counting))
    return calls


def test_repeated_base_settings_classes_stay_bounded(monkeypatch):
    # Twenty copies of the same base at each of six levels: walking every base at every
    # depth would read C0 20**6 times. Each class is read once; C7 names itself as a base,
    # and C0 sits at the last level ``INCLUDE_DEPTH`` reaches.
    calls = _count_entries(monkeypatch)
    src = "from flask import Flask\napp = Flask(__name__)\nclass C0:\n"
    src += "    SESSION_COOKIE_SECURE = False\n    DEBUG = False\n"
    for i in range(1, 7):
        src += f"class C{i}(" + ", ".join([f"C{i - 1}"] * 20) + "):\n    LEVEL = 1\n"
    src += "class C7(C6, C7):\n    DEBUG = True\napp.config.from_object(C7)\n"
    res = run({"app.py": src})
    assert len(calls) == 9
    assert sorted((s.kind, s.line) for s in res.sites) == [("cookie_config", 4), ("debug", 19)]


def test_diamond_and_repeated_settings_loads_keep_last_write_order(monkeypatch):
    calls = _count_entries(monkeypatch)
    keys = "".join(f"K{i} = {i}\n" for i in range(2000))
    cfg = keys + "SESSION_COOKIE_HTTPONLY = False\nDEBUG = True\n"
    cfg += "class A:\n    DEBUG = False\nclass B(A):\n    DEBUG = True\n"
    cfg += "class C(A):\n    WTF_CSRF_ENABLED = False\nclass D(B, C):\n    pass\n"
    head = "from flask import Flask\napp = Flask(__name__)\n@app.post('/x')\ndef x():\n    pass\n"
    loads = "app.config.from_object('cfg')\napp.config.from_pyfile('cfg.py')\n" * 1000
    # The module is loaded 2,000 times and read once; the write after the last load wins.
    res = run({"app.py": head + loads + "app.config['DEBUG'] = False\n", "cfg.py": cfg})
    assert len(calls) == 2002 + 1
    assert not [s for s in res.sites if s.kind == "debug"]
    assert [s.kind for s in res.sites] == ["cookie_config"]
    # A load after the write wins over it.
    res = run({"app.py": head + "app.config['DEBUG'] = False\n" + loads, "cfg.py": cfg})
    assert [(s.kind, s.line) for s in res.sites if s.kind == "debug"] == [("debug", 2002)]
    # D(B, C) writes A, B, A, C, D in order: C's copy of A comes last, so A's DEBUG wins,
    # as a full walk of every base would give, and C's WTF_CSRF_ENABLED is read.
    res = run({"app.py": head + "app.config.from_object('cfg.D')\n", "cfg.py": cfg})
    assert not [s for s in res.sites if s.kind == "debug"]
    assert [r.csrf.state for r in res.routes] == ["off"]


def test_apps_in_the_root_directory_are_one_app_and_nested_roots_are_left_out():
    files = {
        "app.py": "from flask import Flask\napp = Flask(__name__)\n@app.get('/mine')\n"
        "def mine():\n    pass\n",
        "admin.py": "from flask import Blueprint, Flask\nadmin = Flask(__name__)\n"
        "panel = Blueprint('panel', __name__)\n@panel.get('/panel')\ndef p():\n    pass\n"
        "admin.register_blueprint(panel)\n",
        "nested/app.py": "from flask import Flask\nsub = Flask(__name__)\n@sub.get('/nested')\n"
        "def n():\n    pass\n",
        "nested/views.py": "from flask import Blueprint\nv = Blueprint('v', __name__)\n"
        "@v.get('/nested-view')\ndef nv():\n    pass\n",
    }
    res = run(files)
    assert res.app.entry_file == "admin.py"
    assert sorted((r.path, r.path_status) for r in res.routes) == [
        ("/mine", "resolved"),
        ("/panel", "resolved"),
    ]


def test_webhook_signature_marker_and_late_csrf_exempt_calls():
    src = """\
import hmac
import stripe
from flask import Flask, request
from flask_wtf.csrf import CSRFProtect

app = Flask(__name__)
csrf = CSRFProtect(app)


def check(sig):
    return hmac.compare_digest(sig, "x")


@app.post("/webhooks/stripe")
def stripe_hook():
    return stripe.Webhook.construct_event(request.data, request.headers["Stripe-Signature"], "k")


@app.post("/webhooks/github")
def github_hook():
    return check(request.headers.get("X-Hub-Signature-256"))


@app.post("/webhooks/open")
def open_hook():
    return request.json


csrf.exempt(open_hook)
"""
    res = run({"app.py": src})
    got = {r.path: (r.markers, r.csrf.state) for r in res.routes}
    assert got == {
        "/webhooks/stripe": ({"webhook_signature"}, "protected"),
        "/webhooks/github": ({"webhook_signature"}, "protected"),
        "/webhooks/open": (set(), "exempt"),
    }


def test_outbound_client_logins_are_not_auth_evidence():
    src = """\
import ftplib
import smtplib
from ftplib import FTP_TLS
from flask import Flask
app = Flask(__name__)


@app.get("/sync")
def sync():
    ftp = ftplib.FTP("ftp.example.invalid")
    ftp.login("sync", "pw")
    return "ok"


@app.get("/mail")
def mail():
    with smtplib.SMTP_SSL("smtp.example.invalid") as smtp:
        smtp.login("u", "pw")
    tls = FTP_TLS("ftp.example.invalid")
    tls.login("u", "pw")
    return "ok"


@app.get("/check")
def check():
    verify_token(request.args["t"])
    return "ok"
"""
    assert {r.path: r.auth.state for r in run({"app.py": src}).routes} == {
        "/sync": "none",
        "/mail": "none",
        "/check": "heuristic",
    }


# --- per-app scoping (final review I5 + minor 5) ------------------------------------------

GUARDED = """\
@{app}.before_request
def require_login():
    if not session.get("user"):
        abort(401)


@{app}.post("/a")
def a():
    return ""
"""
UNGUARDED = """\
@{app}.post("/b")
def b():
    return ""


@{app}.put("/c")
def c():
    return ""


@{app}.delete("/d")
def d():
    return ""
"""
HEAD = "from flask import Flask, abort, session\n"
ONE_FILE = (
    HEAD
    + "app1 = Flask(__name__)\napp2 = Flask(__name__)\n\n\n"
    + GUARDED.format(app="app1")
    + "\n\n"
    + UNGUARDED.format(app="app2")
)
TWO_FILES = {
    "a.py": HEAD + "app = Flask(__name__)\n\n\n" + GUARDED.format(app="app"),
    "b.py": HEAD + "app = Flask(__name__)\n\n\n" + UNGUARDED.format(app="app"),
}


def _project(tmp_path, files):
    for rel, text in files.items():
        (tmp_path / rel).write_text(text)
    mf = [ManifestFile(rel, None, (tmp_path / rel).stat().st_size, []) for rel in sorted(files)]
    return analyze(tmp_path, Manifest(str(tmp_path), mf, None, {}))


def _auth(routes):
    return {r.path: r.auth.state for r in routes}


def _api_auth(out):
    return sorted(
        (f.file, f.line_start) for f in out.findings if f.rule_id.startswith("vibescan.api_auth.")
    )


def test_a_before_request_guard_covers_only_its_own_app_in_one_file(tmp_path):
    # app1's guard must not cover app2's routes (spec §5.2: it "applies to X's routes").
    res = run({"app.py": ONE_FILE})
    assert _auth(res.routes) == {"/a": "global", "/b": "none", "/c": "none", "/d": "none"}
    out = _project(tmp_path, {"app.py": ONE_FILE})
    assert _auth(out.routes) == {"/a": "global", "/b": "none", "/c": "none", "/d": "none"}
    lines = {r.path: r.line for r in out.routes}
    assert _api_auth(out) == sorted(("app.py", lines[p]) for p in ("/b", "/c", "/d"))


def test_a_before_request_guard_covers_only_its_own_app_in_one_directory(tmp_path):
    res = run(TWO_FILES)
    assert _auth(res.routes) == {"/a": "global", "/b": "none", "/c": "none", "/d": "none"}
    out = _project(tmp_path, TWO_FILES)
    assert _auth(out.routes) == {"/a": "global", "/b": "none", "/c": "none", "/d": "none"}
    assert [f for f, _ in _api_auth(out)] == ["b.py", "b.py", "b.py"]


PER_APP = """\
from flask import Flask
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_wtf.csrf import CSRFProtect

app1 = Flask(__name__)
app2 = Flask(__name__)
app1.config["SESSION_COOKIE_SECURE"] = False
app2.config["SESSION_COOKIE_SECURE"] = True
app1.config["MAX_CONTENT_LENGTH"] = 1024
app2.config["WTF_CSRF_ENABLED"] = False
limiter = Limiter(get_remote_address, app=app1, default_limits=["10/minute"])
CSRFProtect(app1)


@app1.post("/one")
def one():
    return ""


@app2.post("/two")
def two():
    return ""
"""


def test_config_limiter_and_csrf_belong_to_their_own_app():
    # Minor 5: app2's SESSION_COOKIE_SECURE = True does not hide app1's False, and app2's
    # WTF_CSRF_ENABLED = False does not switch app1's CSRF off.
    res = run({"app.py": PER_APP})
    got = {r.path: (r.rate_limit.state, r.csrf.state, r.body_limit, r.markers) for r in res.routes}
    assert got == {
        "/one": ("global", "protected", "1024", set()),
        "/two": ("none", "off", None, {"limiter_unapplied"}),
    }
    cookie = [
        (s.line, s.data["settings"][0]["setting"]) for s in res.sites if s.kind == "cookie_config"
    ]
    assert cookie == [(8, "SESSION_COOKIE_SECURE")]
    assert res.app.csrf_global == "unknown"
    assert [e.marker for e in res.app.limiters] == ["Limiter(default_limits)"]
    # A second limiter bound with init_app limits app2 only.
    late = PER_APP + (
        "limiter2 = Limiter(get_remote_address, default_limits=['5/minute'])\n"
        "limiter2.init_app(app2)\n"
    )
    states = {r.path: [e.line for e in r.rate_limit.evidence] for r in run({"app.py": late}).routes}
    assert states == {"/one": [12], "/two": [24]}


def test_a_limiter_bound_to_an_app_it_cannot_name_limits_every_app():
    src = PER_APP.replace("app=app1, ", "") + ("\n\ndef setup(app):\n    limiter.init_app(app)\n")
    assert {r.path: r.rate_limit.state for r in run({"app.py": src}).routes} == {
        "/one": "global",
        "/two": "global",
    }


APP_REQUEST = """\
from flask import Blueprint, Flask, abort, session

app1 = Flask(__name__)
app2 = Flask(__name__)
auth = Blueprint("auth", __name__, url_prefix="/auth")


@auth.before_app_request
def need_user():
    if not session.get("user"):
        abort(401)


@auth.post("/x")
def x():
    return ""


@app1.post("/one")
def one():
    return ""


@app2.post("/two")
def two():
    return ""
"""


def test_before_app_request_applies_to_the_apps_that_register_the_blueprint():
    res = run({"app.py": APP_REQUEST + "app1.register_blueprint(auth)\n"})
    assert _auth(res.routes) == {"/auth/x": "global", "/one": "global", "/two": "none"}
    # Registered on no app it can be read on: it cannot be scoped, so nothing is certain.
    res = run({"app.py": APP_REQUEST})
    assert _auth(res.routes) == {"/auth/x": "unknown", "/one": "unknown", "/two": "unknown"}
    # With one app in the root it is that app's guard, as before.
    single = APP_REQUEST.replace("app2 = Flask(__name__)\n", "app2 = app1\n")
    single = single.replace("@app2.post", "@app1.post")
    assert set(_auth(run({"app.py": single}).routes).values()) == {"global"}


def test_an_unmounted_blueprint_of_several_apps_is_unknown_when_any_app_is_guarded():
    loose = 'from flask import Blueprint\nbp = Blueprint("loose", __name__)\n'
    loose += '@bp.post("/loose")\ndef loose():\n    return ""\n'
    res = run({"app.py": ONE_FILE, "views.py": loose})
    assert _auth(res.routes)["/loose"] == "unknown"
    unguarded = ONE_FILE.replace("@app1.before_request\n", "")
    res = run({"app.py": unguarded, "views.py": loose})
    assert _auth(res.routes)["/loose"] == "none"


FACTORY_AND_MODULE = {
    "app.py": """\
from flask import Flask, abort, session

app = Flask(__name__)


@app.before_request
def guard():
    if not session.get("user"):
        abort(401)


@app.post("/main")
def main():
    return ""


def create_app():
    app = Flask(__name__)

    @app.post("/factory")
    def factory():
        return ""

    return app
""",
    "wsgi.py": """\
from app import create_app

application = create_app()


@application.post("/w")
def w():
    return ""
""",
}


def test_a_factory_app_is_not_the_module_app_of_the_same_name():
    res = run(FACTORY_AND_MODULE)
    assert _auth(res.routes) == {"/main": "global", "/factory": "none", "/w": "none"}
    files = dict(FACTORY_AND_MODULE)
    files["wsgi.py"] += "\n\nfrom app import guard\napplication.before_request(guard)\n"
    assert _auth(run(files).routes) == {"/main": "global", "/factory": "global", "/w": "global"}


def test_many_apps_and_app_wide_blueprint_guards_stay_bounded():
    # 120 apps each registering the same 120 blueprints, each with a before_app_request:
    # the per-app guard sets read at most MAX_CHAINS mount chains per blueprint.
    n = 120
    src = "from flask import Blueprint, Flask, abort, session\n"
    src += "".join(f"a{i} = Flask(__name__)\n" for i in range(n))
    for i in range(n):
        src += (
            f"b{i} = Blueprint('b{i}', __name__)\n@b{i}.before_app_request\ndef g{i}():\n"
            f"    if not session.get('u'):\n        abort(401)\n"
            f"@b{i}.post('/b{i}')\ndef r{i}():\n    pass\n"
            f"a{i}.config['SESSION_COOKIE_SECURE'] = {i % 2 == 0}\n"
            f"@a{i}.post('/a{i}')\ndef h{i}():\n    pass\n"
        )
    src += "".join(f"a{i}.register_blueprint(b{j})\n" for i in range(n) for j in range(n))
    start = time.monotonic()
    res = run({"app.py": src})
    assert time.monotonic() - start < 2
    states = _auth(res.routes)
    # Each blueprint's chains stop at MAX_CHAINS (a0..a7), so the guard set of a8.. cannot
    # be read: unknown, never none.
    assert {states[f"/a{i}"] for i in range(8)} == {"global"}
    assert {states[f"/a{i}"] for i in range(8, n)} == {"unknown"}
    assert {states[f"/b{i}"] for i in range(n)} == {"global"}
    assert len([s for s in res.sites if s.kind == "cookie_config"]) == n // 2


def test_an_app_wide_guard_reached_past_the_mount_depth_is_unknown_for_the_other_app():
    # auth is registered on app1 directly and on app2 through nine nested blueprints, one
    # more than INCLUDE_DEPTH reads: app2's set cannot be read, so its route is unknown.
    chain = "".join(f"c{i} = Blueprint('c{i}', __name__)\n" for i in range(9))
    chain += "".join(f"c{i}.register_blueprint(c{i + 1})\n" for i in range(8))
    chain += "c8.register_blueprint(auth)\napp2.register_blueprint(c0)\n"
    src = APP_REQUEST + "app1.register_blueprint(auth)\n" + chain
    states = _auth(run({"app.py": src}).routes)
    assert (states["/one"], states["/two"]) == ("global", "unknown")
    # Eight nested blueprints are within the depth: auth then covers app2 as well.
    short = src.replace("c7.register_blueprint(c8)\n", "").replace(
        "c8.register_blueprint", "c7.register_blueprint"
    )
    states = _auth(run({"app.py": short}).routes)
    assert (states["/one"], states["/two"]) == ("global", "global")


def test_a_register_blueprint_on_an_app_it_cannot_name_makes_the_other_apps_unknown(tmp_path):
    # auth is registered on app1, and again on a receiver the adapter cannot resolve: that
    # mount may be app2, so app2's set is not complete and its route is unknown, never none.
    base = APP_REQUEST + "app1.register_blueprint(auth)\n"
    loop = base + "for a in (app1, app2):\n    a.register_blueprint(auth)\n"
    states = _auth(run({"app.py": loop}).routes)
    assert (states["/one"], states["/two"]) == ("global", "unknown")
    out = _project(tmp_path, {"app.py": loop})
    assert _auth(out.routes)["/two"] == "unknown"
    assert _api_auth(out) == []
    pick = base + "target = app2 if X else app1\ntarget.register_blueprint(auth)\n"
    states = _auth(run({"app.py": pick}).routes)
    assert (states["/one"], states["/two"]) == ("global", "unknown")
    # Through a nested blueprint the unknown mount propagates to the guarded child.
    nested = APP_REQUEST + "outer = Blueprint('outer', __name__)\n"
    nested += "outer.register_blueprint(auth)\napp1.register_blueprint(outer)\n"
    nested += "for a in (app1, app2):\n    a.register_blueprint(outer)\n"
    states = _auth(run({"app.py": nested}).routes)
    assert (states["/one"], states["/two"]) == ("global", "unknown")
    # Registered on app1 only, every receiver resolved: app2 is still none.
    states = _auth(run({"app.py": base}).routes)
    assert (states["/one"], states["/two"]) == ("global", "none")


# a blueprint argument the adapter cannot resolve may be the app-wide guard's blueprint (FU2)
OPAQUE_ARGS = {
    "loop_over_list": "ALL = [auth]\nfor bp in ALL:\n    app2.register_blueprint(bp)\n",
    "dict_value": "BPS = {'auth': auth}\napp2.register_blueprint(BPS['auth'])\n",
    "call_result": "app2.register_blueprint(get_bp())\n",
    "keyword_argument": "app2.register_blueprint(blueprint=get_bp())\n",
    "tuple_loop": "for a, b in [(app2, auth)]:\n    a.register_blueprint(b)\n",
    "dict_value_loop": "BPS = {'auth': auth}\nfor a in (app2,):\n    a.register_blueprint(BPS['auth'])\n",
    "via_nested_blueprint": (
        "inner = Blueprint('inner', __name__)\ninner.register_blueprint(get_bp())\n"
        "app2.register_blueprint(inner)\n"
    ),
}


@pytest.mark.parametrize("reg", OPAQUE_ARGS.values(), ids=OPAQUE_ARGS.keys())
def test_an_unresolvable_blueprint_argument_makes_that_apps_routes_unknown(tmp_path, reg):
    src = APP_REQUEST + "app1.register_blueprint(auth)\n" + reg
    states = _auth(run({"app.py": src}).routes)
    assert (states["/one"], states["/two"]) == ("global", "unknown")
    out = _project(tmp_path, {"app.py": src})
    assert _auth(out.routes)["/two"] == "unknown"
    assert _api_auth(out) == []


def test_an_unresolvable_blueprint_argument_on_the_guarded_app_leaves_the_other_none():
    src = APP_REQUEST + "app1.register_blueprint(auth)\napp1.register_blueprint(get_bp())\n"
    states = _auth(run({"app.py": src}).routes)
    assert (states["/one"], states["/two"]) == ("global", "none")
    # with no app-wide blueprint guard an opaque argument changes nothing
    plain = APP_REQUEST.replace("@auth.before_app_request\n", "@auth.before_request\n")
    states = _auth(run({"app.py": plain + "app2.register_blueprint(get_bp())\n"}).routes)
    assert (states["/one"], states["/two"]) == ("none", "none")
