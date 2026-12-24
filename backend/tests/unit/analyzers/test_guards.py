from collections import Counter

import pytest

from app.analyzers.guards import (
    Edge,
    auth_word,
    limit_word,
    resolve_auth,
    resolve_limit,
    scan_edge,
)
from app.analyzers.model import State
from app.analyzers.routes import AdapterResult, make_route
from tests.unit.analyzers.factories import app, ev


@pytest.mark.parametrize(
    "name,hit",
    [
        ("requireAuth", True),
        ("ensureLoggedIn", True),
        ("checkJwt", True),
        ("require_admin", True),
        ("current_user", True),
        ("apiKey", True),
        ("get_db", False),
        ("db", False),
        ("limiter", False),
        ("CORS", False),
        ("csrf", False),
        ("handler", False),
        ("encode", False),
    ],
)
def test_auth_word(name, hit):
    assert auth_word(name) is hit


def test_word_rules_use_the_final_name():
    assert auth_word("jwt.encode") is False and auth_word("passport.authenticate") is True
    assert auth_word("auth.get_db") is False and auth_word("GET_DB") is False
    assert limit_word("limiter") is True and limit_word("bruteForce") is True
    assert limit_word("app.throttle") is True and limit_word("handler") is False


def test_auth_preference():
    x, h, g = (
        ev(strength="explicit"),
        ev(strength="heuristic"),
        ev(scope="app", strength="explicit"),
    )
    assert resolve_auth([x], [], [g], unknown=True, edge=True).state == "explicit"
    assert resolve_auth([h], [], [g], unknown=False, edge=False).state == "global"
    assert resolve_auth([h], [], [], unknown=True, edge=True).state == "heuristic"
    assert resolve_auth([], [], [], unknown=True, edge=True).state == "unknown"
    assert resolve_auth([], [], [], unknown=False, edge=True).state == "edge"
    assert resolve_auth([], [], [], unknown=False, edge=False).state == "none"
    assert (
        len(
            resolve_auth(
                [ev(marker=f"m{i}") for i in range(9)], [], [], unknown=False, edge=False
            ).evidence
        )
        == 6
    )


def test_auth_evidence_is_the_chosen_items():
    x = ev(marker="login_required")
    h = ev(marker="check_token", strength="heuristic")
    rx = ev(marker="bp_guard", scope="router")
    g = ev(marker="before_request", scope="app")
    assert resolve_auth([h, x], [rx], [g], unknown=False, edge=False).evidence == [x, rx]
    assert resolve_auth([h], [], [g], unknown=False, edge=False).evidence == [g]
    assert resolve_auth([], [h], [], unknown=False, edge=False).evidence == [h]
    assert resolve_auth([], [], [], unknown=True, edge=False).evidence == []


def test_limit_preference():
    r, g = ev(marker="limiter.limit"), ev(marker="default_limits", scope="app")
    assert resolve_limit([r], [], [g], exempt=True, edge=False).state == "exempt"
    assert resolve_limit([r], [], [g], exempt=False, edge=False).state == "route"
    assert resolve_limit([], [r], [g], exempt=False, edge=False).state == "router"
    assert resolve_limit([], [], [g], exempt=False, edge=True).state == "global"
    assert resolve_limit([], [], [], exempt=False, edge=True).state == "edge"


def test_limit_evidence_and_none():
    r, g = ev(marker="limiter.limit"), ev(marker="default_limits", scope="app")
    assert resolve_limit([r], [], [g], exempt=False, edge=False).evidence == [r]
    assert resolve_limit([], [], [g], exempt=False, edge=False).evidence == [g]
    assert resolve_limit([], [], [], exempt=False, edge=False) == State("none", [])


@pytest.mark.parametrize(
    "files,expected",
    [
        (
            {"infra/nginx.conf": "location / {\n  auth_request /auth;\n}\n"},
            Edge(True, False, ("infra/nginx.conf",)),
        ),
        ({"nginx.conf": "limit_req zone=one burst=5;\n"}, Edge(False, True, ("nginx.conf",))),
        ({"nginx.conf": "# limit_req zone=one;\n"}, Edge()),
        ({"Caddyfile": "basicauth /admin/* {\n}\n"}, Edge(True, False, ("Caddyfile",))),
        (
            {"traefik.yml": "middlewares:\n  a:\n    rateLimit:\n      average: 5\n"},
            Edge(False, True, ("traefik.yml",)),
        ),
        ({"main.tf": "throttling_rate_limit = 10\n"}, Edge(False, True, ("main.tf",))),
        ({"infra/nginx/nginx.conf": "server_tokens on;\nautoindex on;\n"}, Edge()),
    ],
)
def test_scan_edge(files, expected):
    assert scan_edge(files, Counter()) == expected


@pytest.mark.parametrize(
    "files,expected",
    [
        ({"a.conf": "server { # auth_basic on;\n}\n"}, Edge()),
        ({"a.conf": "auth_basic off;\n"}, Edge()),
        ({"a.conf": 'auth_basic "Admin";\n'}, Edge(True, False, ("a.conf",))),
        (
            {"Caddyfile.prod": "forward_auth authelia:9091\n"},
            Edge(True, False, ("Caddyfile.prod",)),
        ),
        ({"Caddyfile": "rate_limit {\n}\n"}, Edge(False, True, ("Caddyfile",))),
        ({"Caddyfile": "basic_auth /admin/* {\n}\n"}, Edge(True, False, ("Caddyfile",))),
        ({"t.toml": "[http.middlewares.a.forwardAuth]\n"}, Edge(True, False, ("t.toml",))),
        ({"kong.yaml": "plugins:\n- name: rate-limiting\n"}, Edge(False, True, ("kong.yaml",))),
        ({"cf.json": '{"ThrottlingRateLimit": 10}\n'}, Edge(False, True, ("cf.json",))),
        # Each keyword belongs to its own file types.
        ({"app.py": "auth_request = 1\nlimit_req = 2\n"}, Edge()),
        ({"x.toml": "throttling_rate_limit = 10\n"}, Edge()),
        ({"x.json": '{"rateLimit": 5}\n'}, Edge()),
        ({"nginx.conf": "my_auth_request_x on;\n"}, Edge()),
        # Traefik's camelCase keys count only in a Traefik config, never in an OpenAPI
        # document whose security scheme happens to be named basicAuth.
        (
            {"openapi.yaml": "components:\n  securitySchemes:\n    basicAuth:\n      type: http\n"},
            Edge(),
        ),
        ({"api.yml": "x-limits:\n  rateLimit: 5\n"}, Edge()),
        (
            {"compose.yml": "labels:\n  - traefik.http.middlewares.a.forwardAuth.address=x\n"},
            Edge(True, False, ("compose.yml",)),
        ),
        (
            {"b.conf": "limit_req zone=a;\n", "a.conf": "auth_request /a;\n"},
            Edge(True, True, ("a.conf", "b.conf")),
        ),
    ],
)
def test_scan_edge_file_types_and_comments(files, expected):
    assert scan_edge(files, Counter()) == expected


def test_edge_to_json_caps_files():
    files = tuple(f"n{i:02}.conf" for i in range(25))
    assert Edge(True, False, files).to_json() == {
        "auth": True,
        "limit": False,
        "files": list(files[:20]),
    }
    assert Edge().to_json() == {"auth": False, "limit": False, "files": []}


def test_make_route_fills_flags_and_confidence():
    a = app(framework="flask")
    common = dict(
        methods=["POST"],
        path="//api//login/",
        path_status="resolved",
        handler="login",
        file="app.py",
        line=3,
        handler_line=4,
        auth=State("none"),
        rate_limit=State("none"),
        csrf=State("unknown"),
        body=["form"],
    )
    r = make_route(a, **common, markers={"reads_password"})
    assert (r.path, r.classes, r.mutating, r.test_code, r.confidence) == (
        "/api/login",
        ["login"],
        True,
        False,
        "high",
    )
    assert r.app_id == a.id and r.framework == "flask" and r.kind == "route"
    assert r.markers == {"reads_password"} and r.body_limit is None and r.id == ""
    assert make_route(a, **common, via_import=True).confidence == "medium"
    assert make_route(a, **{**common, "path_status": "prefix_unknown"}).confidence == "low"
    assert make_route(a, **{**common, "file": "tests/test_app.py"}).confidence == "low"
    assert make_route(a, **{**common, "file": "tests/test_app.py"}).test_code is True
    star = make_route(a, **{**common, "methods": ["*"], "body": []}, write_marker=True)
    assert (
        star.mutating is True and make_route(a, **{**common, "methods": ["GET"]}).mutating is False
    )
    dj = make_route(app(framework="django"), **{**common, "path": "/a/b/"})
    assert dj.path == "/a/b/"
    assert AdapterResult(a, [r], []).routes == [r]
