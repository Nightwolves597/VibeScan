import json

import pytest
from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.responses import PlainTextResponse
from fastapi.testclient import TestClient
from starlette.datastructures import Headers

from app.security import CSP, LocalOnlyMiddleware, SecurityHeadersMiddleware, host_without_port


def build_app() -> FastAPI:
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    app.add_middleware(SecurityHeadersMiddleware)
    app.add_middleware(LocalOnlyMiddleware)

    @app.get("/")
    async def index() -> PlainTextResponse:
        return PlainTextResponse("<html>")

    @app.get("/flutter_bootstrap.js")
    async def bootstrap() -> PlainTextResponse:
        return PlainTextResponse("//js")

    @app.get("/api/ping")
    async def ping() -> dict:
        return {"ok": True}

    @app.post("/api/echo")
    async def echo() -> dict:
        return {"ok": True}

    @app.delete("/api/echo")
    async def delete_echo() -> dict:
        return {"ok": True}

    return app


@pytest.fixture
def plain() -> TestClient:
    return TestClient(build_app(), base_url="http://127.0.0.1")


@pytest.fixture
def ui() -> TestClient:
    return TestClient(build_app(), base_url="http://127.0.0.1", headers={"X-VibeScan": "1"})


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("127.0.0.1", "127.0.0.1"),
        ("127.0.0.1:8000", "127.0.0.1"),
        ("LocalHost:8003", "localhost"),
        ("[::1]:8000", "[::1]"),
        ("[::1]", "[::1]"),
        ("", ""),
        ("[::1]evil.example", ""),
        ("[::1", ""),
        ("127.0.0.1:abc", ""),
        ("127.0.0.1:", ""),
        ("localhost:80:80", ""),
    ],
)
def test_host_without_port(raw, expected):
    assert host_without_port(raw) == expected


@pytest.mark.parametrize("host", ["127.0.0.1", "127.0.0.1:8000", "localhost:8000", "[::1]:8000"])
def test_allowed_hosts_pass(plain, host):
    assert plain.get("/api/ping", headers={"Host": host}).status_code == 200


@pytest.mark.parametrize(
    "host",
    [
        "evil.example",
        "127.0.0.1.evil.example",
        "192.168.1.5:8000",
        "[::1]evil.example",
        "127.0.0.1:abc",
    ],
)
def test_other_hosts_get_400_bad_host(plain, host):
    r = plain.get("/api/ping", headers={"Host": host})
    assert r.status_code == 400
    assert r.json()["error"]["code"] == "bad_host"
    assert r.json()["error"]["hint"]


def test_mutating_without_client_header_is_403(plain):
    r = plain.post("/api/echo", json={"a": 1})
    assert r.status_code == 403
    assert r.json()["error"]["code"] == "missing_client_header"
    assert plain.post("/api/echo", json={"a": 1}, headers={"X-VibeScan": "0"}).status_code == 403
    assert plain.delete("/api/echo").status_code == 403


def test_get_does_not_need_client_header(plain):
    assert plain.get("/api/ping").status_code == 200


@pytest.mark.parametrize("site", ["cross-site", "same-site", "CROSS-SITE"])
def test_cross_site_fetch_is_403(ui, site):
    r = ui.get("/api/ping", headers={"Sec-Fetch-Site": site})
    assert r.status_code == 403
    assert r.json()["error"]["code"] == "cross_site_blocked"


@pytest.mark.parametrize("site", ["same-origin", "none"])
def test_same_origin_and_typed_url_pass(ui, site):
    assert ui.post("/api/echo", json={}, headers={"Sec-Fetch-Site": site}).status_code == 200
    assert ui.get("/api/ping", headers={"Sec-Fetch-Site": site}).status_code == 200


def test_text_plain_body_is_415(ui):
    r = ui.post("/api/echo", content=b"hello", headers={"Content-Type": "text/plain"})
    assert r.status_code == 415
    assert r.json()["error"]["code"] == "unsupported_media_type"
    form = {"Content-Type": "application/x-www-form-urlencoded"}
    assert ui.post("/api/echo", content=b"a=1", headers=form).status_code == 415


def test_json_with_charset_multipart_and_empty_body_pass(ui):
    r = ui.post(
        "/api/echo", content=b"{}", headers={"Content-Type": "application/json; charset=utf-8"}
    )
    assert r.status_code == 200
    r = ui.post("/api/echo", files={"file": ("a.zip", b"PK\x03\x04", "application/zip")})
    assert r.status_code == 200
    assert ui.post("/api/echo").status_code == 200  # cancel-style POST without a body
    assert ui.delete("/api/echo").status_code == 200


def test_security_headers_on_every_response(ui):
    r = ui.get("/api/ping")
    assert r.headers["content-security-policy"] == CSP
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["referrer-policy"] == "no-referrer"
    assert r.headers["x-frame-options"] == "DENY"
    assert "cache-control" not in r.headers
    assert CSP.startswith("default-src 'self'; script-src 'self' 'wasm-unsafe-eval';")
    assert "connect-src 'self'" in CSP and "worker-src 'self' blob:" in CSP


def test_no_cache_on_shell_paths(ui):
    assert ui.get("/").headers["cache-control"] == "no-cache"
    assert ui.get("/flutter_bootstrap.js").headers["cache-control"] == "no-cache"


def test_websocket_handshake_is_refused():
    app = build_app()

    @app.websocket("/ws")
    async def ws(websocket: WebSocket) -> None:
        await websocket.accept()
        await websocket.send_text("hi")

    client = TestClient(app, base_url="http://127.0.0.1")
    with pytest.raises(WebSocketDisconnect), client.websocket_connect("/ws"):
        pass


def test_chunked_text_plain_body_without_content_length_is_415(ui):
    def body():
        yield b"hello"

    r = ui.post("/api/echo", content=body(), headers={"Content-Type": "text/plain"})
    assert r.status_code == 415
    assert r.json()["error"]["code"] == "unsupported_media_type"


@pytest.mark.parametrize("method", ["put", "patch"])
def test_put_and_patch_need_client_header_and_json(plain, ui, method):
    r = getattr(plain, method)("/api/echo", json={})
    assert r.status_code == 403
    assert r.json()["error"]["code"] == "missing_client_header"
    # Reaches the app (no PUT/PATCH route -> 405), i.e. passes every guard.
    assert getattr(ui, method)("/api/echo", json={}).status_code == 405


def test_body_without_content_type_is_415(ui):
    r = ui.post("/api/echo", content=b"hello")
    assert r.status_code == 415
    assert r.json()["error"]["code"] == "unsupported_media_type"


@pytest.mark.parametrize("ctype", ["application/jsonx", "application/json-evil", "text/json"])
def test_lookalike_json_content_types_are_415(ui, ctype):
    assert ui.post("/api/echo", content=b"{}", headers={"Content-Type": ctype}).status_code == 415


@pytest.mark.parametrize(
    "ctype", ["application/vnd.api+json", "Application/JSON ; charset=utf-8", "multipart/form-data"]
)
def test_json_variants_pass(ui, ctype):
    assert ui.post("/api/echo", content=b"{}", headers={"Content-Type": ctype}).status_code == 200


def test_check_without_host_header_is_bad_host():
    rejection = LocalOnlyMiddleware.check("GET", Headers())
    assert rejection is not None
    assert rejection.status_code == 400
    assert json.loads(rejection.body)["error"]["code"] == "bad_host"


def test_mixed_case_localhost_with_port_passes_middleware(plain):
    assert plain.get("/api/ping", headers={"Host": "LocalHost:8003"}).status_code == 200


def test_no_cache_on_index_html_and_version_json():
    app = build_app()

    @app.get("/index.html")
    async def index_html() -> PlainTextResponse:
        return PlainTextResponse("<html>")

    @app.get("/version.json")
    async def version() -> dict:
        return {"v": 1}

    client = TestClient(app, base_url="http://127.0.0.1")
    for path in ("/index.html", "/version.json"):
        assert client.get(path).headers["cache-control"] == "no-cache"


def test_no_cache_on_every_non_api_get_and_head():
    app = build_app()

    @app.get("/main.dart.js")
    async def main_js() -> PlainTextResponse:
        return PlainTextResponse("//js")

    @app.get("/{rest:path}")
    async def spa(rest: str) -> PlainTextResponse:
        return PlainTextResponse("<html>")

    client = TestClient(app, base_url="http://127.0.0.1")
    for path in ("/main.dart.js", "/canvaskit/canvaskit.wasm", "/scans/1/findings", "/apiary.js"):
        assert client.get(path).headers["cache-control"] == "no-cache", path
        assert client.head(path).headers["cache-control"] == "no-cache", path


def test_api_responses_keep_no_cache_header_untouched():
    client = TestClient(build_app(), base_url="http://127.0.0.1", headers={"X-VibeScan": "1"})
    assert "cache-control" not in client.get("/api/ping").headers
    assert "cache-control" not in client.get("/api/nowhere").headers
    assert "cache-control" not in client.post("/api/echo").headers
    # non-GET/HEAD requests are never marked, wherever they land
    assert "cache-control" not in client.post("/elsewhere").headers
