import json
import logging

from fastapi.testclient import TestClient
from starlette.middleware.body_limit import RequestBodyLimitMiddleware
from starlette.routing import Mount
from starlette.staticfiles import StaticFiles

from app import main
from app.config import Settings
from app.db.session import SCHEMA_HINT
from app.db.settings_store import read_settings
from app.jobs import hooks
from app.jobs.runner import JobRunner
from app.main import create_app
from app.security import (
    CSP,
    BodyLimitEnvelopeMiddleware,
    LocalOnlyMiddleware,
    SecurityHeadersMiddleware,
)
from tests.helpers import stamp_schema_version

UI_HEADERS = {"X-VibeScan": "1"}


def start(settings: Settings) -> TestClient:
    """A client whose lifespan runs when used as a context manager (same as the fixture)."""
    return TestClient(create_app(settings), base_url="http://127.0.0.1", headers=UI_HEADERS)


def fake_build(tmp_path, monkeypatch):
    web = tmp_path / "web"
    web.mkdir()
    (web / "index.html").write_text(
        "<!doctype html><title>VibeScan</title><div id=app></div>", encoding="utf-8"
    )
    (web / "flutter_bootstrap.js").write_text("// bootstrap", encoding="utf-8")
    (web / "main.dart.js").write_text("// app", encoding="utf-8")
    monkeypatch.setattr(Settings, "static_dir", property(lambda self: web))
    return web


def test_app_starts_and_exposes_state(app, client, settings, capabilities_file):
    state = app.state
    assert state.settings is settings
    assert state.schema_ok is True and state.schema_error is None
    assert state.session_factory is not None and state.engine is not None
    assert state.capabilities.bandit_version == "1.9.4"
    assert state.capabilities.semgrep_available is False
    assert isinstance(state.runner, JobRunner)
    assert settings.uploads_dir.is_dir() and settings.ws_dir.is_dir() and settings.logs_dir.is_dir()


def test_docs_routes_are_disabled(app, client):
    assert app.docs_url is None and app.redoc_url is None and app.openapi_url is None
    for path in ("/docs", "/redoc", "/openapi.json"):
        r = client.get(path)
        assert r.status_code == 404, path
        assert r.json()["error"]["code"] == "not_found"


def test_unknown_api_route_returns_404_envelope(client):
    r = client.get("/api/nowhere/deeper")
    assert r.status_code == 404
    err = r.json()["error"]
    assert err["code"] == "not_found"
    assert "/api/nowhere/deeper" in err["message"] and err["hint"]
    assert r.headers["content-security-policy"].startswith("default-src 'self'")
    assert client.delete("/api/nowhere").status_code == 404


def test_guards_are_wired(client):
    r = client.get("/api/nowhere", headers={"Host": "evil.example"})
    assert r.status_code == 400 and r.json()["error"]["code"] == "bad_host"
    r = client.post("/api/nowhere", headers={"X-VibeScan": "0"})
    assert r.status_code == 403 and r.json()["error"]["code"] == "missing_client_header"


def test_guard_rejections_carry_security_headers(client):
    r = client.post("/api/nowhere", headers={"X-VibeScan": "0"})
    assert r.status_code == 403
    assert r.headers["content-security-policy"].startswith("default-src 'self'")
    assert r.headers["x-content-type-options"] == "nosniff"
    r = client.get("/api/nowhere", headers={"Host": "evil.example"})
    assert r.status_code == 400
    assert r.headers["x-content-type-options"] == "nosniff"


def test_middleware_order_and_body_limit(app, settings):
    # user_middleware[0] is the outermost: security headers wrap the guards so that guard
    # rejections still carry CSP/nosniff; the body limit sits innermost of the three.
    assert [m.cls for m in app.user_middleware] == [
        SecurityHeadersMiddleware,
        LocalOnlyMiddleware,
        BodyLimitEnvelopeMiddleware,
        RequestBodyLimitMiddleware,
    ]
    expected = settings.max_upload_bytes + 1024 * 1024
    assert app.user_middleware[2].kwargs["max_body_size"] == expected
    assert app.user_middleware[3].kwargs["max_body_size"] == expected


def test_oversized_content_length_gets_the_json_413_envelope(client, settings):
    too_big = str(settings.max_upload_bytes + 10 * 1024 * 1024)
    r = client.post(
        "/api/health",
        content=b"{}",
        headers={"Content-Type": "application/json", "Content-Length": too_big},
    )
    assert r.status_code == 413
    err = r.json()["error"]
    assert err["code"] == "upload_too_large" and err["message"] and err["hint"]
    assert "node_modules" in err["hint"]
    assert r.headers["content-type"].startswith("application/json")
    assert r.headers["content-security-policy"].startswith("default-src 'self'")


def test_chunked_body_over_the_limit_gets_413_with_hint(settings):
    small = Settings(_env_file=None, data_dir=settings.data_dir, max_upload_bytes=1)

    def body():
        yield b"x" * (2 * 1024 * 1024)

    with start(small) as c:
        r = c.patch("/api/settings", content=body(), headers={"Content-Type": "application/json"})
    assert r.status_code == 413
    err = r.json()["error"]
    assert err["code"] == "upload_too_large" and err["hint"]


def test_index_and_spa_fallback_when_build_exists(settings, tmp_path, monkeypatch):
    fake_build(tmp_path, monkeypatch)
    with start(settings) as c:
        r = c.get("/")
        assert r.status_code == 200 and "<title>VibeScan</title>" in r.text
        assert r.headers["content-type"].startswith("text/html")
        assert r.headers["cache-control"] == "no-cache"
        assert c.get("/flutter_bootstrap.js").text == "// bootstrap"
        # every served file revalidates (ETag stays, so it is a cheap 304): no stale main.dart.js
        main = c.get("/main.dart.js")
        assert main.text == "// app" and main.headers["cache-control"] == "no-cache"
        assert (
            c.get("/main.dart.js", headers={"If-None-Match": main.headers["etag"]}).status_code
            == 304
        )
        # go_router path URL on reload: a browser navigation (Accept: text/html) gets index.html
        deep = c.get("/scans/0123abcd/findings", headers={"Accept": "text/html"})
        assert deep.status_code == 200 and "<title>VibeScan</title>" in deep.text
        assert deep.headers["cache-control"] == "no-cache"
        # a font/asset fetch (fontFallbackBaseUrl) never gets index.html, even under a directory
        font = c.get("/fonts/fallback/NotoColorEmoji.ttf", headers={"Accept": "font/ttf,*/*;q=0.8"})
        assert font.status_code == 404 and "<title>" not in font.text
        # a non-navigation request for a missing asset stays a plain 404, not index.html
        assert c.get("/missing.js", headers={"Accept": "*/*"}).status_code == 404
        api = c.get("/api/nowhere")  # the API never falls back to index.html
        assert api.status_code == 404 and api.json()["error"]["code"] == "not_found"
        assert "cache-control" not in api.headers


def test_root_is_404_envelope_without_build(settings, tmp_path, monkeypatch):
    monkeypatch.setattr(Settings, "static_dir", property(lambda self: tmp_path / "missing"))
    with start(settings) as c:
        r = c.get("/")
        assert r.status_code == 404 and r.json()["error"]["code"] == "not_found"


def test_schema_mismatch_keeps_server_alive(settings, caplog):
    stamp_schema_version(settings.db_path, 99)
    caplog.set_level(logging.ERROR, logger="vibescan.main")
    with start(settings) as c:
        state = c.app.state
        assert state.schema_ok is False and state.session_factory is None
        assert "99" in state.schema_error
        assert c.get("/api/nowhere").status_code == 404  # still answering requests
        assert c.get("/docs").status_code == 404
    assert SCHEMA_HINT in caplog.text and "99" in caplog.text


def test_corrupt_database_starts_in_degraded_mode(settings, caplog):
    settings.ensure_dirs()
    settings.db_path.write_bytes(b"this is definitely not a sqlite file" * 64)
    caplog.set_level(logging.WARNING, logger="vibescan.main")
    with start(settings) as c:
        state = c.app.state
        assert state.schema_ok is False and state.session_factory is None
        assert state.schema_error
        health = c.get("/api/health")
        assert health.status_code == 200
        body = health.json()
        assert body["status"] == "degraded" and body["db"] is False and body["schema_ok"] is False
        r = c.get("/api/settings")
        assert r.status_code == 503
        err = r.json()["error"]
        assert err["code"] == "schema_mismatch" and err["hint"] == SCHEMA_HINT
    assert SCHEMA_HINT in caplog.text


def test_unhandled_error_500_carries_security_headers(settings):
    app = create_app(settings)

    @app.get("/api/boom")
    async def boom():
        raise RuntimeError("kaboom")

    app.router.routes.insert(0, app.router.routes.pop())  # ahead of the /api fallback
    with TestClient(
        app, base_url="http://127.0.0.1", headers=UI_HEADERS, raise_server_exceptions=False
    ) as c:
        r = c.get("/api/boom")
    assert r.status_code == 500
    err = r.json()["error"]
    assert err["code"] == "internal_error" and err["hint"] and "kaboom" not in r.text
    assert r.headers["content-security-policy"] == CSP
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["referrer-policy"] == "no-referrer"
    assert r.headers["x-frame-options"] == "DENY"


def test_seed_file_is_imported_at_startup(settings):
    seed = {"model_tag": "qwen2.5-coder:7b", "gen_tok_s": 23.5, "prefill_tok_s": 410}
    (settings.data_dir / "settings.seed.json").write_text(json.dumps(seed), encoding="utf-8")
    with start(settings) as c:
        values = read_settings(c.app.state.session_factory)
    assert values["model_tag"] == "qwen2.5-coder:7b"
    assert values["gen_tok_s"] == 23.5 and values["prefill_tok_s"] == 410.0


def test_restart_on_same_database_is_fine(settings):
    with start(settings) as c:
        assert c.app.state.schema_ok is True
    with start(settings) as c:
        assert c.app.state.schema_ok is True


def test_unknown_api_route_stays_404_when_spa_is_mounted(settings, tmp_path, monkeypatch):
    fake_build(tmp_path, monkeypatch)
    with start(settings) as c:
        for method in ("get", "post", "patch", "delete"):
            r = getattr(c, method)(f"/api/nowhere/{method}")
            assert r.status_code == 404, method
            assert r.json()["error"]["code"] == "not_found"


def test_method_probe_ignores_mounts_that_match_any_method(settings, tmp_path):
    # Starlette Mount objects match every method, so probing them would turn 404 into 405.
    # (app.frontend() keeps its routes out of app.router.routes, so mount one explicitly.)
    web = tmp_path / "mounted"
    web.mkdir()
    (web / "index.html").write_text("<title>x</title>", encoding="utf-8")
    app = create_app(settings)
    app.router.routes.append(Mount("/", app=StaticFiles(directory=web, html=True)))
    with TestClient(app, base_url="http://127.0.0.1", headers=UI_HEADERS) as c:
        r = c.get("/api/nowhere")
        assert r.status_code == 404 and r.json()["error"]["code"] == "not_found"
        r = c.post("/api/nowhere")
        assert r.status_code == 404 and r.json()["error"]["code"] == "not_found"


def test_lifespan_loads_plugins_and_binds_the_loop(settings, tmp_path, monkeypatch):
    pkg = tmp_path / "vs_fn03_main"
    pkg.mkdir()
    (pkg / "__init__.py").write_text("")
    (pkg / "plugin.py").write_text(
        "from app.jobs import hooks\n\n\nasync def h(ctx):\n    pass\n\n\n"
        "def register():\n    hooks.register_after_summary('from_plugin', h)\n"
    )
    monkeypatch.syspath_prepend(str(tmp_path))
    monkeypatch.setattr(hooks, "PLUGIN_MODULES", ("vs_fn03_main.plugin",))
    with TestClient(main.create_app(settings), base_url="http://127.0.0.1"):
        assert hooks.registered() == ["from_plugin"]
        assert hooks.app_loop() is not None
    assert hooks.app_loop() is None  # runner.stop() unbinds its own loop


def test_optional_routers_are_included_when_importable(settings, tmp_path, monkeypatch):
    (tmp_path / "vs_fn03_router.py").write_text(
        "from fastapi import APIRouter\n\nrouter = APIRouter(prefix='/api')\n\n\n"
        "@router.get('/fn03-ping')\ndef ping():\n    return {'ok': True}\n"
    )
    monkeypatch.syspath_prepend(str(tmp_path))
    monkeypatch.setattr(
        main, "OPTIONAL_ROUTER_MODULES", ("vs_fn03_absent_router", "vs_fn03_router")
    )
    with TestClient(main.create_app(settings), base_url="http://127.0.0.1") as c:
        assert c.get("/api/fn03-ping").json() == {"ok": True}
        assert c.get("/api/fn03-absent").json()["error"]["code"] == "not_found"
