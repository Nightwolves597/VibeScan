from app.analyzers.corpus import Corpus
from app.analyzers.detect import AppRoot
from app.analyzers.guards import Edge
from app.analyzers.routes.django import adapt

URLS = """\
from django.contrib import admin
from django.urls import include, path, re_path
from shop import views

urlpatterns = [
    path("admin/", admin.site.urls),
    path("search/", views.search),
    path("notes/save/", views.save_note),
    path("secret/", login_required(views.secret)),
    path("items/<int:pk>/", views.ItemView.as_view()),
    re_path(r"^legacy/(?P<id>\\d+)$", views.legacy),
    path("api/", include("shop.api_urls")),
]
"""
VIEWS = """\
from django.views.decorators.http import require_POST
from django.views.generic import UpdateView


def search(request):
    return request.GET.get("q")


@require_POST
def save_note(request):
    request.session["note"] = request.POST["note"]


def secret(request):
    return ""


class ItemView(UpdateView):
    pass


def legacy(request, id):
    if not request.user.is_authenticated:
        raise PermissionDenied
    user = request.user
    user.is_superuser = True
    return ""
"""
API_URLS = (
    "from django.urls import include, path\nfrom rest_framework.routers import DefaultRouter\n"
    'from shop.api import NoteViewSet\n\nrouter = DefaultRouter()\nrouter.register(r"notes", NoteViewSet)\n'
    'urlpatterns = [path("", include(router.urls))]\n'
)
API = (
    "from rest_framework import viewsets\n\nclass NoteViewSet(viewsets.ModelViewSet):\n"
    "    permission_classes = [IsAuthenticated]\n"
)
SETTINGS = (
    'DEBUG = True\nALLOWED_HOSTS = ["*"]\nINSTALLED_APPS = ["shop", "rest_framework"]\n'
    'MIDDLEWARE = ["django.contrib.sessions.middleware.SessionMiddleware"]\nROOT_URLCONF = "site.urls"\n'
    "SESSION_COOKIE_SECURE = False\nSESSION_COOKIE_AGE = 60 * 60 * 24 * 365\n"
    "CORS_ALLOW_ALL_ORIGINS = True\nCORS_ALLOW_CREDENTIALS = True\n"
)


def files(**over):
    base = {
        "dj/manage.py": "",
        "dj/site/settings.py": SETTINGS,
        "dj/site/urls.py": URLS,
        "dj/shop/views.py": VIEWS,
        "dj/shop/api_urls.py": API_URLS,
        "dj/shop/api.py": API,
    }
    return {**base, **over}


def run(fs):
    return adapt(AppRoot("django", "dj", "dj/manage.py", 1), Corpus.from_texts(fs), Edge())


def test_url_tree_methods_and_states():
    res = run(files())
    got = sorted(
        (r.file, r.line, r.methods, r.path, r.path_status, r.auth.state, r.mutating, r.csrf.state)
        for r in res.routes
    )
    assert got == [
        ("dj/shop/api_urls.py", 6, ["GET", "POST"], "/api/notes/", "resolved", "explicit", True, "off"),
        ("dj/shop/api_urls.py", 6, ["GET", "PUT", "PATCH", "DELETE"], "/api/notes/:pk/", "resolved", "explicit", True, "off"),
        ("dj/site/urls.py", 6, ["*"], "/admin/*", "resolved", "explicit", False, "off"),
        ("dj/site/urls.py", 7, ["*"], "/search/", "resolved", "none", False, "off"),
        ("dj/site/urls.py", 8, ["POST"], "/notes/save/", "resolved", "none", True, "off"),
        ("dj/site/urls.py", 9, ["*"], "/secret/", "resolved", "explicit", False, "off"),
        ("dj/site/urls.py", 10, ["GET", "POST"], "/items/:pk/", "resolved", "none", True, "off"),
        ("dj/site/urls.py", 11, ["*"], "^legacy/(?P<id>\\d+)$", "pattern", "heuristic", False, "off"),
    ]  # fmt: skip
    assert next(r for r in res.routes if r.path == "/notes/save/").markers == {"session_write"}
    assert sorted((s.kind, s.line) for s in res.sites) == [
        ("allowed_hosts", 2),
        ("cookie_config", 6),
        ("cors", 8),
        ("debug", 1),
        ("session_lifetime", 7),
    ]
    sites = {s.kind: s.data for s in res.sites}
    assert sites["debug"]["allowed_hosts_wildcard"] is True
    assert sites["session_lifetime"]["seconds"] == 31_536_000
    assert sites["cors"] == {"mode": "reflect", "credentials": True}
    assert (res.app.entry_file, res.app.entry_line) == ("dj/site/urls.py", 5)


def test_login_required_middleware_is_global_and_include_cycles_end():
    mw = SETTINGS.replace(
        '"django.contrib.sessions.middleware.SessionMiddleware"',
        '"django.contrib.auth.middleware.LoginRequiredMiddleware"',
    )
    states = {r.path: r.auth.state for r in run(files(**{"dj/site/settings.py": mw})).routes}
    assert states["/search/"] == "global"
    loop = {
        "dj/manage.py": "",
        "dj/site/settings.py": 'INSTALLED_APPS = []\nROOT_URLCONF = "a.urls"\n',
        "dj/a/urls.py": (
            'from django.urls import include, path\nurlpatterns = [path("b/", include("b.urls"))]\n'
        ),
        "dj/b/urls.py": (
            "from django.urls import include, path\nfrom b import v\n"
            'urlpatterns = [path("a/", include("a.urls")), path("x/", v.x)]\n'
        ),
        "dj/b/v.py": "def x(request):\n    return ''\n",
    }
    assert [r.path for r in run(loop).routes] == ["/b/x/"]


EXTRA_SETTINGS = """\
INSTALLED_APPS = ["rest_framework"]
MIDDLEWARE = ["django.middleware.csrf.CsrfViewMiddleware"]
ROOT_URLCONF = "p.urls"
REST_FRAMEWORK = {
    "DEFAULT_THROTTLE_CLASSES": ["rest_framework.throttling.UserRateThrottle"],
    "DEFAULT_THROTTLE_RATES": {"user": "100/day"},
}
SESSION_COOKIE_HTTPONLY = False
if DEBUG:
    CSRF_COOKIE_SECURE = False
"""
EXTRA_URLS = """\
from django.urls import path
from django.views.static import serve
from django.views.decorators.csrf import csrf_exempt
from rest_framework.routers import SimpleRouter
from p import views
from p.api import Things

router = SimpleRouter(trailing_slash=False)
router.register("things", Things)
urlpatterns = [
    path("hook/", csrf_exempt(views.hook)),
    path("media/<path:path>", serve, {"document_root": "/m", "show_indexes": True}),
]
urlpatterns += router.urls
"""
EXTRA_API = """\
from rest_framework import mixins, viewsets
from rest_framework.decorators import action


class Things(mixins.ListModelMixin, mixins.RetrieveModelMixin, viewsets.GenericViewSet):
    lookup_field = "slug"

    @action(detail=True, methods=["post"], url_path="pub", throttle_classes=[])
    def publish(self, request, slug=None):
        return ""
"""


def test_drf_extras_csrf_exempt_static_site_and_cookie_dev_flag():
    fs = {
        "q/manage.py": "",
        "q/p/settings.py": EXTRA_SETTINGS,
        "q/p/urls.py": EXTRA_URLS,
        "q/p/views.py": "import json\n\ndef hook(request):\n    return json.loads(request.body)\n",
        "q/p/api.py": EXTRA_API,
    }
    res = adapt(AppRoot("django", "q", "q/manage.py", 1), Corpus.from_texts(fs), Edge())
    got = sorted(
        (r.path, r.methods, r.handler, r.rate_limit.state, r.csrf.state) for r in res.routes
    )
    assert got == [
        ("/hook/", ["*"], "hook", "none", "exempt"),
        ("/media/*path", ["*"], "serve", "none", "protected"),
        ("/things", ["GET"], "Things", "global", "protected"),
        ("/things/:slug", ["GET"], "Things", "global", "protected"),
        ("/things/:slug/pub", ["POST"], "Things.publish", "none", "protected"),
    ]
    assert next(r for r in res.routes if r.path == "/hook/").body == ["json"]
    assert res.app.csrf_global == "protected"
    sites = {s.kind: (s.line, s.data) for s in res.sites}
    assert sites["static"] == (12, {"mount": "/media/*path", "reason": "show_indexes"})
    line, cookie = sites["cookie_config"]
    assert line == 8 and [s["setting"] for s in cookie["settings"]] == [
        "SESSION_COOKIE_HTTPONLY",
        "CSRF_COOKIE_SECURE",
    ]
    assert cookie["dev"] is False  # one offending setting outside `if DEBUG:`


def test_include_fan_out_is_bounded():
    fs = {"h/manage.py": "", "h/s.py": 'INSTALLED_APPS = []\nROOT_URLCONF = "m0"\n'}
    for i in range(8):  # m0 … m7 include the next one 20 times; m8 is at depth 8
        inc = ", ".join(f'path("p{j}/", include("m{i + 1}"))' for j in range(20))
        fs[f"h/m{i}.py"] = f"urlpatterns = [{inc}]\n"
    fs["h/m8.py"] = "urlpatterns = [" + ", ".join(f'path("r{j}/", v)' for j in range(50)) + "]\n"
    res = adapt(AppRoot("django", "h", "h/manage.py", 1), Corpus.from_texts(fs), Edge())
    assert 0 < len(res.routes) <= 5001


def test_self_including_pattern_list_stops_at_the_include_depth():
    urls = (
        "from django.urls import include, path\n"
        'extra = [path("x/", include((extra, "ns"))), path("y/", v)]\n'
        'urlpatterns = [path("", include(extra))]\n'
    )
    fs = {"s/manage.py": "", "s/st.py": 'INSTALLED_APPS = []\nROOT_URLCONF = "urls"\n'}
    fs["s/urls.py"] = urls
    res = adapt(AppRoot("django", "s", "s/manage.py", 1), Corpus.from_texts(fs), Edge())
    assert sorted(r.path for r in res.routes) == sorted("/" + "x/" * n + "y/" for n in range(8))
