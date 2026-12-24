import pytest

from app.analyzers.paths import (
    convention_path,
    django_path,
    fastapi_path,
    flask_path,
    join_paths,
    matcher_regex,
    normalize_path,
)


def test_join_and_normalise():
    assert join_paths("/auth", "/login") == "/auth/login"
    assert join_paths("/", "/") == "/" and join_paths("…", "/x") == "…/x"
    assert normalize_path("api//users/", framework="flask") == "/api/users"
    assert normalize_path("api//users/", framework="django") == "/api/users/"
    assert normalize_path("/a\x00b\x7f", framework="express") == "/a?b?"
    assert len(normalize_path("/" + "a" * 300, framework="express")) == 256


def test_framework_param_syntax():
    assert flask_path("/u/<int:id>/<path:rest>/<name>") == "/u/:id/*rest/:name"
    assert fastapi_path("/orders/{order_id}/{p:path}") == "/orders/:order_id/*p"
    assert django_path("customer/<str:cid>/") == "/customer/:cid/"


@pytest.mark.parametrize(
    "segments,path",
    [
        (["api", "users", "index"], "/api/users"),
        (["api", "[id]"], "/api/:id"),
        (["(shop)", "api", "[...slug]"], "/api/*slug"),
        (["[[...slug]]"], "/*slug?"),
        (["[[opt]]"], "/:opt?"),
        (["[id=integer]"], "/:id"),
        (["index"], "/"),
    ],
)
def test_convention_segments(segments, path):
    assert convention_path(segments) == path


@pytest.mark.parametrize(
    "matcher,rx",
    [
        ("/api/:path*", r"^/api(?:/.*)?$"),
        ("/admin/:p+", r"^/admin/.+$"),
        ("/dashboard/:id", r"^/dashboard/[^/]+$"),
        ("/about", r"^/about$"),
        (
            "/((?!api|_next/static|_next/image|favicon.ico).*)",
            r"^/((?!api|_next/static|_next/image|favicon.ico).*)$",
        ),
        ("/:path((?!x).*)", None),
        ("/a/:id(\\d+)", None),
    ],
)
def test_matcher_translation(matcher, rx):
    assert matcher_regex(matcher) == rx


def test_edges_of_joining_and_param_syntax():
    assert join_paths("/api/", "") == "/api/" and join_paths() == "/"
    assert join_paths("…", "users/", "/") == "…/users/"
    assert normalize_path("…/users/", framework="flask") == "…/users"
    assert normalize_path("", framework="express") == "/"
    assert flask_path("/c/<string(length=2):code>") == "/c/:code"
    assert fastapi_path("/items/{item_id:int}") == "/items/:item_id"
    assert django_path("files/<path:rest>") == "/files/*rest"
    assert convention_path(["blog", "[slug]-[id]"]) == "/blog/:slug-:id"


@pytest.mark.parametrize(
    "matcher,rx",
    [
        ("/:locale?/account", r"^(?:/[^/]+)?/account$"),
        ("/api/:path*/edit", r"^/api(?:/.*)?/edit$"),
        ("/files/:name.json", None),
        ("/api/*", None),
        ("/x:y", None),
        ("/{a}", None),
        ("/((?!api\\.png).*)", None),
    ],
)
def test_matcher_edges(matcher, rx):
    assert matcher_regex(matcher) == rx
