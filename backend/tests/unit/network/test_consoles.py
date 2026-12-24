import dataclasses
import json
import re

import pytest

from app.netpolicy import NETWORK_CAPS
from app.network.consoles import run_http
from app.network.mapper import MapContext, map_target
from app.network.tcp_scan import new_obs, run_ports
from tests.fakes import netbox as fk
from tests.network_helpers import make_plan, transport_for

SECRETS = (b"fake-jwt-secret-value", b"fake-db-password")


async def http_scan(slots, **kw):
    plan = make_plan(slots, **kw)
    obs = new_obs(plan)
    async with transport_for(plan) as t:
        await run_ports(t, plan, obs)
        result = await run_http(t, plan, obs)
    return obs, result, t


async def test_http_app_paths_are_classified_and_secrets_never_leave(netbox):
    app = netbox.add(fk.http_app(), plan_port=8080)
    obs, result, _ = await http_scan(netbox.slots())
    h = obs.targets["127.0.0.1"].ports[8080].http
    exposed = {p.path: p.signature for p in h.paths if p.cls == "exposed"}
    assert exposed == {
        "/.env": "dotenv",
        "/.git/HEAD": "git_head",
        "/actuator/env": "actuator_env",
        "/phpmyadmin/": "phpmyadmin",
        "/docs": "swagger_ui",
        "/openapi.json": "openapi",
        "/graphql": "graphql_explorer",
        "/metrics": "prometheus_metrics",
    }
    env = next(p for p in h.paths if p.path == "/.env")
    assert env.extra == {"keys": 3, "key_names": ["JWT_SECRET", "DATABASE_URL"]}
    assert (h.scheme, h.title, h.password_form, h.server, h.x_powered_by) == (
        "http",
        "Shop login",
        True,
        "fakehttpd/2.4.1",
        "Express",
    )
    assert ("HEAD", "/backup.sql") in app.requests and app.violations == []
    assert {m for m, _ in app.requests} <= {"GET", "HEAD"} and result.status == "ran"
    dumped = json.dumps(dataclasses.asdict(obs), default=str).encode()
    assert not any(s in dumped for s in SECRETS)


async def test_request_headers_are_exactly_the_four(netbox):
    app = netbox.add(fk.http_app(), plan_port=8080)
    await http_scan(netbox.slots(), host="localhost")
    h = app.seen_headers[0]
    assert set(h) == {"host", "user-agent", "accept", "connection"}
    assert h["host"] == "localhost:8080" and h["user-agent"].startswith("VibeScan/")
    assert (
        h["user-agent"].endswith(" (owner-attested read-only check)") and h["connection"] == "close"
    )


async def test_a_spa_answering_everything_exposes_nothing(netbox):
    netbox.add(fk.http_spa(), plan_port=5173)
    obs, _, _ = await http_scan(netbox.slots())
    assert [
        p.path for p in obs.targets["127.0.0.1"].ports[5173].http.paths if p.cls == "exposed"
    ] == []


async def test_redirects_are_recorded_not_followed(netbox):
    r = netbox.add(fk.http_redirect(), plan_port=3000)
    obs, _, _ = await http_scan(netbox.slots())
    h = obs.targets["127.0.0.1"].ports[3000].http
    assert (h.status, h.location) == (302, "elsewhere.test")
    assert next(p for p in h.paths if p.path == "/admin").cls == "protected"
    assert all(target != "/login" for _, target in r.requests[:2])


async def test_a_big_body_is_cut_at_64_kib(netbox):
    netbox.add(fk.http_big(), plan_port=8000)
    from app.network.http_probe import http_request

    plan = make_plan(netbox.slots())
    async with transport_for(plan) as t:
        resp = await http_request(
            t, "127.0.0.1", netbox.slots()[8000], scheme="http", host=None, path="/"
        )
    assert (len(resp.body), resp.truncated) == (65536, True)


async def test_a_small_http_budget_cuts_tier_b_and_reports_cap_reached(netbox):
    netbox.add(fk.http_app(), plan_port=8080)
    caps = dataclasses.replace(NETWORK_CAPS["loopback"], max_http=20)
    _, result, _ = await http_scan(netbox.slots(), caps=caps)
    assert (result.status, result.reason) == ("partial", "cap_reached")


async def test_docker_identification_replaces_the_path_list(netbox):
    d = netbox.add(fk.docker(), plan_port=2375)
    obs, _, _ = await http_scan(netbox.slots())
    p = obs.targets["127.0.0.1"].ports[2375]
    assert p.facts == {"docker_open": True, "engine_version": "24.0.7"}
    assert d.requests == [("GET", "/_ping"), ("GET", "/version")]


def _secured(status):
    """ES `GET /`, CouchDB `/_all_dbs` and Qdrant `/collections` demanding a password."""
    deny = (status, {"content-type": "application/json"}, b'{"error":"unauthorized"}')
    welcome = (200, {"content-type": "application/json"}, b'{"couchdb":"Welcome"}')
    return {
        9200: fk.http_routes({"/": deny}),
        5984: fk.http_routes({"/": welcome, "/_all_dbs": deny}),
        6333: fk.http_routes({"/collections": deny}),
    }


@pytest.mark.parametrize("status", [401, 403])
async def test_a_database_that_demands_a_password_records_auth_required(netbox, status):
    for port, service in _secured(status).items():
        netbox.add(service, plan_port=port)
    obs, _, _ = await http_scan(netbox.slots())
    target = obs.targets["127.0.0.1"]
    assert {port: target.ports[port].facts for port in (9200, 5984, 6333)} == {
        9200: {"es_open": False, "auth_required": True},
        5984: {"couch_admin_party": False, "auth_required": True},
        6333: {"open": False, "auth_required": True},
    }
    for scope in ("private", "public"):
        assert map_target(target, MapContext("db.lan", "db.lan", scope, False)) == []


async def test_a_web_app_on_the_elasticsearch_port_is_only_port_open(netbox):
    netbox.add(fk.http_routes({}), plan_port=9200)  # 404 for everything
    obs, _, _ = await http_scan(netbox.slots())
    target = obs.targets["127.0.0.1"]
    assert target.ports[9200].facts == {"es_open": False}
    for scope, severity in (("private", "high"), ("public", "critical")):
        got = map_target(target, MapContext("db.lan", "db.lan", scope, False))
        assert [(d.rule_id, d.severity, d.confidence, d.evidence["observed"]) for d in got] == [
            ("vibescan.net.db_port_exposed", severity, "medium", ["port open"])
        ]


def _resp(status, body, content_type="text/plain"):
    from app.network.http_probe import HttpResponse

    return HttpResponse(status, "OK", (("content-type", content_type),), body, False, 1)


def test_a_catch_all_text_answer_does_not_hide_a_real_dotenv():
    from app.network.consoles import classify, fallback_of

    fallback = fallback_of(_resp(200, b"OK"))
    env = classify("/.env", "GET", _resp(200, b"A_KEY=1\nBB=2\n"), fallback)
    same = classify("/.git/HEAD", "GET", _resp(200, b"OK"), fallback)
    assert (env.cls, env.signature, env.extra) == (
        "exposed",
        "dotenv",
        {"keys": 2, "key_names": ["A_KEY"]},
    )
    assert (same.cls, same.signature) == ("absent", None)


async def test_a_catch_all_json_api_exposes_no_head_only_path(netbox):
    """Every GET and HEAD answers 200 application/json: the canary hides the HEAD paths too."""
    answer = fk.page(200, fk.JSON, '{"status":"ok"}')
    app = netbox.add(fk.HttpService("catch_all_json", lambda _path: answer), plan_port=8080)
    obs, result, _ = await http_scan(netbox.slots())
    h = obs.targets["127.0.0.1"].ports[8080].http
    head = {p.path: p.cls for p in h.paths if p.method == "HEAD"}
    assert head == {
        "/actuator/heapdump": "absent",
        "/backup.sql": "absent",
        "/db.sqlite3": "absent",
    }
    assert [p.path for p in h.paths if p.cls == "exposed"] == []
    assert ("HEAD", "/actuator/heapdump") in app.requests and result.status == "ran"


def _head(content_type, length=None):
    from app.network.http_probe import HttpResponse

    headers = [("content-type", content_type)]
    if length is not None:
        headers.append(("content-length", str(length)))
    return HttpResponse(200, "OK", tuple(headers), b"", False, 1)


def test_a_same_media_canary_hides_a_head_path_whatever_its_size():
    from app.network.consoles import classify, fallback_of

    fallback = fallback_of(_resp(200, b"OK", "application/octet-stream"))

    def cls(content_type, length=None):
        return classify("/backup.sql", "HEAD", _head(content_type, length), fallback).cls

    assert cls("application/octet-stream", 2) == "absent"
    assert cls("Application/Octet-Stream; x=1") == "absent"
    assert cls("application/octet-stream", 5 * 1024 * 1024) == "absent"
    assert cls("application/sql", 2) == "exposed"
    assert classify("/backup.sql", "HEAD", _head("text/plain", 2), None).cls == "absent"
    page = fallback_of(_resp(200, b"<title>App</title>", "text/html"))
    dump = classify("/actuator/heapdump", "HEAD", _head("application/octet-stream", 9), page)
    assert (dump.cls, dump.signature) == ("exposed", "heapdump")


def test_status_classes():
    from app.network.consoles import classify

    def cls(status, location=None):
        from app.network.http_probe import HttpResponse

        headers = (("location", location),) if location else ()
        return classify("/admin", "GET", HttpResponse(status, "", headers, b"", False, 1), None).cls

    assert [cls(s) for s in (200, 401, 403, 404, 405, 410, 500, 503)] == [
        "absent",
        "protected",
        "protected",
        "absent",
        "absent",
        "absent",
        "error",
        "error",
    ]
    assert (cls(302, "/signin?next=/admin"), cls(301, "/home")) == ("protected", "redirect")
    assert classify("/admin", "GET", None, None).cls == "error"


async def test_http_off_and_no_service_are_skipped(netbox):
    from app.network.observations import Probes

    netbox.add(fk.http_app(), plan_port=8080)
    _, off, _ = await http_scan(netbox.slots(), probes=Probes(http=False))
    netbox.add(fk.redis(), plan_port=6379)
    _, none, _ = await http_scan({6379: netbox.slots()[6379]})
    assert (off.status, off.reason) == ("skipped", "probe_off")
    assert (none.status, none.reason) == ("skipped", "no_http_service")


async def test_a_tls_server_on_a_plain_web_port_is_recorded_once_as_https(netbox, pki):
    netbox.add(fk.tls_http(pki.valid), plan_port=8000)
    obs, result, _ = await http_scan(netbox.slots())
    h = obs.targets["127.0.0.1"].ports[8000].http
    assert (h.scheme, h.status, h.title, h.hsts, result.status) == (
        "https",
        200,
        "hello",
        False,
        "ran",
    )


async def test_a_silent_custom_port_tries_https_then_http(netbox, monkeypatch):
    from app.network import transport

    monkeypatch.setattr(transport, "TLS_HANDSHAKE_TIMEOUT_S", 0.3)
    app = netbox.add(fk.http_app(), plan_port=8080)
    real = netbox.slots()[8080]
    obs, result, _ = await http_scan({}, custom={9999: real})
    h = obs.targets["127.0.0.1"].ports[9999].http
    assert (h.scheme, h.title, result.status) == ("http", "Shop login", "ran")
    assert app.requests[0] == ("GET", "/")


async def test_status_only_identification_never_reads_the_body(netbox):
    big = b"x" * (1024 * 1024)
    j = netbox.add(
        fk.http_routes({"/api": (200, {}, b'{"version":"2.1"}'), "/api/kernels": (200, {}, big)}),
        plan_port=8888,
    )
    obs, result, t = await http_scan(netbox.slots())
    p = obs.targets["127.0.0.1"].ports[8888]
    assert p.facts == {"jupyter_no_token": True} and p.http is None
    assert j.requests == [("GET", "/api"), ("GET", "/api/kernels")] and result.status == "ran"
    assert t.ledger.totals.bytes_in < 64 * 1024


async def test_root_landing_and_same_origin_location(netbox):
    netbox.add(
        fk.http_routes(
            {
                "/": (302, {"Location": "/@vite/x?token=abc"}, b""),
            }
        ),
        plan_port=5173,
    )
    netbox.add(
        fk.http_routes(
            {
                "/": (
                    200,
                    {"Content-Type": "text/html"},
                    b"<title>Index of /</title><h1>Index of /</h1>",
                ),
            }
        ),
        plan_port=8000,
    )
    obs, _, _ = await http_scan(netbox.slots())
    ports = obs.targets["127.0.0.1"].ports
    assert (ports[5173].http.status, ports[5173].http.location) == (302, "/@vite/x")
    assert ports[8000].http.landing == "directory_listing"


ROOT_SAMPLES = {
    "django_debug": b"because you have <code>DEBUG = True</code> in your Django settings file",
    "werkzeug_debugger": b"<title>TypeError // Werkzeug Debugger</title>",
    "laravel_debug": b"<title>Ignition</title>",
    "spring_whitelabel": b"<h1>Whitelabel Error Page</h1>",
    "express_default": b"<pre>Cannot GET /</pre>",
    "nextjs_dev": b'<script id="__NEXT_DATA__">{"buildId":"development"}</script>',
    "vite_dev": b'<script type="module" src="/@vite/client"></script>',
    "directory_listing": b"<title>Index of /</title>",
    "phpmyadmin": b"<title>phpMyAdmin</title>",
    "adminer": b"<title>Login - Adminer</title>",
    "pgadmin": b"<title>pgAdmin 4</title>",
    "grafana": b"<title>Grafana</title>",
    "jenkins": b"<title>Dashboard [Jenkins]</title>",
    "kibana": b"<title>Kibana</title>",
    "rabbitmq": b"<title>RabbitMQ Management</title>",
    "minio": b"<title>MinIO Console</title>",
    "portainer": b"<title>Portainer</title>",
    "gradio": b"<gradio-app></gradio-app>",
    "streamlit": b"<title>Streamlit</title>",
    "jupyter": b"<title>Home Page - Jupyter Server</title>",
}


def test_root_signatures_are_the_spec_list_in_order_and_each_recognises_its_page():
    from app.network.consoles import ROOT_SIGNATURES, landing

    assert [name for name, _ in ROOT_SIGNATURES] == list(ROOT_SAMPLES)
    assert {name: landing(body) for name, body in ROOT_SAMPLES.items()} == {
        name: name for name in ROOT_SAMPLES
    }
    assert landing(b"<html><title>Shop</title></html>") is None


def test_every_non_login_path_has_a_fingerprint():
    from app.network.consoles import FINGERPRINTS, HEAD_ONLY, LOGIN_PATHS, TIER_A, TIER_B

    assert (len(TIER_A), len(TIER_B), len(HEAD_ONLY)) == (16, 22, 3)
    paths = [p for p in TIER_A + TIER_B + HEAD_ONLY if p not in LOGIN_PATHS]
    assert sorted(FINGERPRINTS) == sorted(paths)


PATH_SAMPLES = [
    ("/.git/config", b"[core]\n\trepositoryformatversion = 0\n", "git_config"),
    ("/.DS_Store", b"\x00\x00\x00\x01Bud1\x00\x00", "ds_store"),
    ("/actuator", b'{"_links":{"self":{"href":"/actuator"}}}', "actuator"),
    ("/server-status", b"<h1>Apache Server Status for x</h1>", "apache_status"),
    ("/debug/pprof/", b"Types of profiles available:", "pprof"),
    ("/h2-console", b"<title>H2 Console</title>", "h2_console"),
    ("/console", b"<title>Werkzeug Debugger</title>", "werkzeug_debugger"),
    ("/graphql", b'{"errors":[{"message":"Must provide query string."}]}', "graphql_explorer"),
    ("/api/users", b'[{"id":1,"email":"a@b.test"}]', "user_records"),
    ("/metrics", b"<html># HELP\n# TYPE\n</html>", None),
    ("/.git/HEAD", b"<html>ref: refs/heads/main</html>", None),
]


def test_path_fingerprint_samples():
    from app.network.consoles import FINGERPRINTS

    got = [(path, FINGERPRINTS[path](_resp(200, body))) for path, body, _ in PATH_SAMPLES]
    assert got == [(path, name) for path, _, name in PATH_SAMPLES]


# ---- the HEAD canary (final review I2) ---------------------------------------------------

HEAD_PATHS = ("/actuator/heapdump", "/backup.sql", "/db.sqlite3")
_CANARY = re.compile(r"\A/vibescan-[0-9a-f]{16}-check(?:\.[a-z0-9]+)?\Z")
_ALL_CANARIES = ["GET", "HEAD", "HEAD", "HEAD"]  # GET, then HEAD bare, `.sql` and `.sqlite3`


class _HeadRewrite(fk.HttpService):
    """An `HttpService` whose HEAD answers are rewritten by `head(result)` before encoding."""

    def __init__(self, name, router, head):
        super().__init__(name, router)
        self.head = head

    def _encode(self, method, result):
        if method != "HEAD":
            return super()._encode(method, result)
        status, headers, body = self.head(result)
        lines = [f"HTTP/1.1 {status} OK", *(f"{k}: {v}" for k, v in headers.items())]
        lines += [f"Content-Length: {len(body)}", "Connection: close"]
        return ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1")


def _head_classes(obs, port):
    h = obs.targets["127.0.0.1"].ports[port].http
    return {p.path: p.cls for p in h.paths if p.method == "HEAD"}, h


def _canaries(app):
    return [(m, t) for m, t in app.requests if _CANARY.match(t)]


async def test_a_spa_whose_head_omits_content_type_exposes_no_head_only_path(netbox):
    """GET canary 200 text/html; every HEAD 200 with a Content-Length and no Content-Type."""
    shell = fk.page(200, fk.HTML, "<html><title>App</title><div id=root></div></html>")
    app = netbox.add(
        _HeadRewrite("spa_bare_head", lambda _path: shell, lambda r: (200, {}, r[2])),
        plan_port=5173,
    )
    obs, result, _ = await http_scan(netbox.slots())
    head, h = _head_classes(obs, 5173)
    assert head == dict.fromkeys(HEAD_PATHS, "absent")
    assert [p.path for p in h.paths if p.cls == "exposed"] == [] and result.status == "ran"
    assert [m for m, _ in _canaries(app)] == _ALL_CANARIES


async def test_a_get_404_server_answering_every_head_with_octet_stream_exposes_nothing(netbox):
    """GET canary 404, but every HEAD (the HEAD canary too) is 200 application/octet-stream."""
    blob = (200, {"Content-Type": "application/octet-stream"}, b"\x00" * 4096)
    routes = {"/": fk.page(200, fk.HTML, "<title>Files</title>")}
    app = netbox.add(
        _HeadRewrite("head_catch_all", lambda p: routes.get(p, fk.NOT_FOUND), lambda _r: blob),
        plan_port=8080,
    )
    obs, result, _ = await http_scan(netbox.slots())
    head, h = _head_classes(obs, 8080)
    assert head == dict.fromkeys(HEAD_PATHS, "absent")
    assert [p.path for p in h.paths if p.cls == "exposed"] == [] and result.status == "ran"
    assert [m for m, _ in _canaries(app)] == _ALL_CANARIES


async def test_a_real_dump_behind_a_head_canary_404_is_still_exposed(netbox):
    app = netbox.add(
        fk.http_routes(
            {
                "/": fk.page(200, fk.HTML, "<title>Shop</title>"),
                "/backup.sql": fk.page(200, "application/sql", b"-- dump\n" * 4096),
            }
        ),
        plan_port=8080,
    )
    obs, result, _ = await http_scan(netbox.slots())
    head, h = _head_classes(obs, 8080)
    assert head == {
        "/actuator/heapdump": "absent",
        "/backup.sql": "exposed",
        "/db.sqlite3": "absent",
    }
    dump = next(p for p in h.paths if p.path == "/backup.sql")
    assert (dump.signature, dump.extra) == ("sql_dump", {"content_type": "application/sql"})
    assert [m for m, _ in _canaries(app)] == _ALL_CANARIES and result.status == "ran"


def _bare_head(status=200, length=4096, content_type=None):
    from app.network.http_probe import HttpResponse

    headers = [("content-length", str(length))]
    if content_type is not None:
        headers.append(("content-type", content_type))
    return HttpResponse(status, "OK", tuple(headers), b"", False, 1)


def test_a_head_answer_without_content_type_is_never_proof():
    """The review's probe: SPA canary 200 text/html, HEAD /backup.sql 200, no Content-Type."""
    from app.network.consoles import classify, fallback_of

    spa = fallback_of(_resp(200, b"<title>App</title><div id=root></div>", "text/html"))
    for fallback in (spa, None):
        got = classify("/backup.sql", "HEAD", _bare_head(), fallback)
        assert (got.cls, got.signature) == ("absent", None)
    for path in HEAD_PATHS:
        assert classify(path, "HEAD", _bare_head(content_type=" ; x=1"), None).cls == "absent"


def test_the_head_canary_hides_a_matching_head_only_path():
    """The review's probe: GET canary 404, every HEAD 200 application/octet-stream."""
    from app.network.consoles import classify, fallback_of, head_fallback_of

    octet = "application/octet-stream"
    assert fallback_of(_resp(404, b"Not Found")) is None
    head_fb = head_fallback_of(_bare_head(content_type=octet))
    assert head_fallback_of(_bare_head(404, content_type=octet)) is None
    for path in HEAD_PATHS:
        got = classify(path, "HEAD", _bare_head(content_type=octet), None, head_fallbacks=[head_fb])
        assert (got.cls, got.signature) == ("absent", None)
    big = _bare_head(length=5 * 1024 * 1024, content_type="application/sql")
    real = classify("/backup.sql", "HEAD", big, None, head_fallbacks=[head_fb])
    assert (real.cls, real.signature) == ("exposed", "sql_dump")
    unseen = classify("/db.sqlite3", "HEAD", _bare_head(content_type=octet), None)
    assert (unseen.cls, unseen.signature) == ("exposed", "sqlite_db")


async def test_the_tier_b_check_reserves_room_for_the_head_canary_and_head_paths(netbox):
    """Root, the GET canary and the HEAD canaries, tier A, then tier B while `remaining` keeps
    `len(TIER_B) + len(HEAD_ONLY) + 1`: a budget of exactly that loads one tier-B path."""
    from app.network.consoles import HEAD_CANARY_SUFFIXES, HEAD_ONLY, TIER_A, TIER_B

    assert HEAD_CANARY_SUFFIXES == ("", ".sql", ".sqlite3")
    assert {p[p.rfind(".") :] for p in HEAD_ONLY if "." in p} == set(HEAD_CANARY_SUFFIXES) - {""}
    netbox.add(fk.http_app(), plan_port=8080)
    budget = 2 + len(HEAD_CANARY_SUFFIXES) + len(TIER_A) + len(TIER_B) + len(HEAD_ONLY) + 1
    caps = dataclasses.replace(NETWORK_CAPS["loopback"], max_http=budget)
    obs, result, _ = await http_scan(netbox.slots(), caps=caps)
    h = obs.targets["127.0.0.1"].ports[8080].http
    assert [p.path for p in h.paths if p.path in TIER_B] == [TIER_B[0]]
    assert [p.path for p in h.paths if p.method == "HEAD"] == list(HEAD_ONLY)
    assert (result.status, result.reason, h.error) == ("partial", "cap_reached", "cap_reached")


# ---- HEAD-only proof (fix-wave re-review R1) ---------------------------------------------

_DUMP_SIZE = 2 * 1024 * 1024  # a dump-sized answer; HEAD sends only its Content-Length


def _sized(path):
    """A size class that differs by path: the HEAD-only paths look dump-sized, the rest small."""
    return _DUMP_SIZE if path in HEAD_PATHS else 40


def _no_high_findings(target):
    for scope in ("private", "public"):
        got = map_target(target, MapContext("box.lan", "box.lan", scope, False))
        assert [(d.rule_id, d.severity) for d in got if d.severity in ("critical", "high")] == []


class _GetNotFound(fk.HttpService):
    """Every GET but `/` answers 404; HEAD answers what the router says (headers only)."""

    def _encode(self, method, result):
        html_root = result[1].get("Content-Type") == fk.HTML
        if method == "GET" and not html_root:
            return super()._encode(method, fk.NOT_FOUND)
        return super()._encode(method, result)


@pytest.mark.parametrize(
    ("media", "get_404"),
    [
        ("application/octet-stream", False),
        ("application/octet-stream", True),
        ("text/plain", False),
        ("text/plain", True),
    ],
    ids=["octet", "octet-get404", "text", "text-get404"],
)
async def test_a_catch_all_whose_size_differs_by_path_exposes_no_head_only_path(
    netbox, media, get_404
):
    """Every HEAD (and, unless `get_404`, every GET) answers 200 `media`, sized by path."""
    root = fk.page(200, fk.HTML, "<title>Files</title>")

    def route(path):
        if path == "/":
            return root
        return (200, {"Content-Type": media}, b"\x00" * _sized(path))

    cls = _GetNotFound if get_404 else fk.HttpService
    app = netbox.add(cls("catch_all_sized", route), plan_port=8080)
    obs, result, _ = await http_scan(netbox.slots())
    head_cls, h = _head_classes(obs, 8080)
    assert head_cls == dict.fromkeys(HEAD_PATHS, "absent")
    assert [p.path for p in h.paths if p.cls == "exposed"] == [] and result.status == "ran"
    assert ("HEAD", "/db.sqlite3") in app.requests
    _no_high_findings(obs.targets["127.0.0.1"])


_BY_EXTENSION = {".sql": "application/sql", ".sqlite3": "application/vnd.sqlite3"}


@pytest.mark.parametrize(
    "default", ["application/octet-stream", fk.HTML], ids=["octet-default", "html-default"]
)
async def test_a_catch_all_that_types_by_extension_exposes_no_head_only_path(netbox, default):
    """Every path, the canaries too, answers 200 with the media type its extension maps to."""

    def route(path):
        if path == "/":
            return fk.page(200, fk.HTML, "<title>Files</title>")
        ext = path[path.rfind(".") :] if "." in path.rsplit("/", 1)[-1] else ""
        return (200, {"Content-Type": _BY_EXTENSION.get(ext, default)}, b"\x00" * _sized(path))

    app = netbox.add(fk.HttpService("catch_all_by_ext", route), plan_port=8080)
    obs, result, _ = await http_scan(netbox.slots())
    head_cls, h = _head_classes(obs, 8080)
    assert head_cls == dict.fromkeys(HEAD_PATHS, "absent")
    assert [p.path for p in h.paths if p.cls == "exposed"] == [] and result.status == "ran"
    assert [(m, t[t.rfind("-check") + 6 :]) for m, t in _canaries(app)] == [
        ("GET", ""),
        ("HEAD", ""),
        ("HEAD", ".sql"),
        ("HEAD", ".sqlite3"),
    ]
    _no_high_findings(obs.targets["127.0.0.1"])


_DUMPS = {
    "/backup.sql": ("application/sql", "sql_dump"),
    "/db.sqlite3": ("application/octet-stream", "sqlite_db"),
    "/actuator/heapdump": ("application/octet-stream", "heapdump"),
}


@pytest.mark.parametrize("host", ["404", "spa"], ids=["host404", "spa"])
async def test_a_real_dump_on_a_normal_host_is_still_exposed_and_critical(netbox, host):
    """Canary 404 (or 200 text/html on an SPA); the dumps answer with their own media type."""
    shell = fk.page(200, fk.HTML, "<html><title>App</title><div id=root></div></html>")
    other = fk.NOT_FOUND if host == "404" else shell

    def route(path):
        if path == "/":
            return shell
        if path in _DUMPS:
            return (200, {"Content-Type": _DUMPS[path][0]}, b"\x00" * _DUMP_SIZE)
        return other

    netbox.add(fk.HttpService("real_dump", route), plan_port=8080)
    obs, result, _ = await http_scan(netbox.slots())
    h = obs.targets["127.0.0.1"].ports[8080].http
    got = {p.path: (p.cls, p.signature) for p in h.paths if p.method == "HEAD"}
    assert got == {path: ("exposed", sig) for path, (_media, sig) in _DUMPS.items()}
    public = map_target(obs.targets["127.0.0.1"], MapContext("x.test", "x.test", "public", False))
    backups = [(d.rule_id, d.severity) for d in public if d.rule_id.endswith("backup_file_exposed")]
    assert backups == [("vibescan.net.backup_file_exposed", "critical")] * 2
    assert result.status == "ran"


def test_head_only_proof_needs_a_path_specific_media_type():
    """text/plain is never proof; octet-stream is proof only when no canary answered with it;
    a same-media canary hides a HEAD-only path whatever its size; an empty file is no dump."""
    from app.network.consoles import classify, fallback_of, head_fallback_of

    big = 5 * 1024 * 1024
    octet = "application/octet-stream"

    def cls(path, content_type, length=big, fallback=None, head_fb=None):
        resp = _head(content_type, length)
        seen = [head_fb] if head_fb is not None else []
        return classify(path, "HEAD", resp, fallback, head_fallbacks=seen).cls

    for path in HEAD_PATHS:
        assert cls(path, "text/plain") == "absent"
        assert cls(path, "text/plain; charset=utf-8") == "absent"
        assert cls(path, "application/json") == "absent"
        assert cls(path, octet) == "exposed"
        assert cls(path, octet, length=0) == "absent"
    for media in ("application/sql", "application/x-sql", "text/x-sql", "application/gzip"):
        assert cls("/backup.sql", media) == "exposed"
    for media in ("application/zip", "application/x-tar"):
        assert cls("/backup.sql", media) == "exposed"
    for media in ("application/vnd.sqlite3", "application/x-sqlite3"):
        assert cls("/db.sqlite3", media) == "exposed"
        assert cls("/actuator/heapdump", media) == "absent"
    assert cls("/actuator/heapdump", "application/sql") == "absent"
    small_octet = head_fallback_of(_head(octet, 40))
    small_get = fallback_of(_resp(200, b"\x00" * 40, octet))
    for path in HEAD_PATHS:
        assert cls(path, octet, head_fb=small_octet) == "absent"
        assert cls(path, octet, fallback=small_get) == "absent"
    assert cls("/backup.sql", "application/sql", head_fb=small_octet) == "exposed"
    by_ext = head_fallback_of(_head("application/sql", 40))
    assert cls("/backup.sql", "application/sql", head_fb=by_ext) == "absent"


# ---- a database that refuses `GET /` (fix-wave re-review R2) -----------------------------

_DENY = (401, {"content-type": "application/json"}, b'{"error":"unauthorized"}')


@pytest.mark.parametrize("status", [401, 403])
async def test_a_couchdb_that_refuses_its_root_is_secured(netbox, status):
    """`require_valid_user`: CouchDB answers 401 on `/` itself and nothing else is asked."""
    deny = (status, *_DENY[1:])
    couch = netbox.add(fk.http_routes({"/": deny, "/_all_dbs": deny}), plan_port=5984)
    obs, _, _ = await http_scan(netbox.slots())
    target = obs.targets["127.0.0.1"]
    assert target.ports[5984].facts == {"auth_required": True}
    assert couch.requests == [("GET", "/")]
    for scope in ("private", "public"):
        assert map_target(target, MapContext("db.lan", "db.lan", scope, False)) == []


@pytest.mark.parametrize("status", [401, 403])
async def test_elasticsearch_and_qdrant_refusing_their_only_request_are_secured(netbox, status):
    """ES asks only `GET /`; Qdrant only `/collections`: a 401/403 there is the whole answer."""
    deny = (status, *_DENY[1:])
    netbox.add(fk.http_routes({"/": deny}), plan_port=9200)
    netbox.add(fk.http_routes({"/": deny, "/collections": deny}), plan_port=6333)
    obs, _, _ = await http_scan(netbox.slots())
    target = obs.targets["127.0.0.1"]
    assert target.ports[9200].facts == {"es_open": False, "auth_required": True}
    assert target.ports[6333].facts == {"open": False, "auth_required": True}
    for scope in ("private", "public"):
        assert map_target(target, MapContext("db.lan", "db.lan", scope, False)) == []


async def test_an_open_couchdb_is_still_datastore_no_auth(netbox):
    welcome = (200, {"content-type": "application/json"}, b'{"couchdb":"Welcome","version":"3"}')
    dbs = (200, {"content-type": "application/json"}, b'["_users","shop"]')
    netbox.add(fk.http_routes({"/": welcome, "/_all_dbs": dbs}), plan_port=5984)
    obs, _, _ = await http_scan(netbox.slots())
    target = obs.targets["127.0.0.1"]
    assert target.ports[5984].facts == {"couch_admin_party": True}
    for scope in ("private", "public"):
        got = map_target(target, MapContext("db.lan", "db.lan", scope, False))
        assert [(d.rule_id, d.severity, d.evidence["observed"]) for d in got] == [
            ("vibescan.net.datastore_no_auth", "critical", ["GET /_all_dbs → 200"])
        ]
