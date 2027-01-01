"""Attack my app, end to end: a deliberately vulnerable app on 127.0.0.1, attacked through the API."""

from __future__ import annotations

import asyncio
import re
import socket
import sqlite3
import threading
import time
import traceback
from collections.abc import Iterator

import pytest
import uvicorn
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse

from app import sysinfo
from app.network.attack.engine import AttackRun, run_attack
from app.network.attack.target import parse_target


def _vulnerable_app() -> FastAPI:
    app = FastAPI()
    db = sqlite3.connect(":memory:", check_same_thread=False)
    db.execute("create table users(id int, email text, password_hash text)")
    db.executemany(
        "insert into users values(?,?,?)", [(1, "a@x.com", "$2b$1"), (2, "b@x.com", "$2b$2")]
    )

    @app.middleware("http")
    async def mw(request: Request, call_next):
        try:
            resp = await call_next(request)
        except Exception:
            resp = PlainTextResponse(traceback.format_exc(), status_code=500)
        if origin := request.headers.get("origin"):
            resp.headers["Access-Control-Allow-Origin"] = origin
            resp.headers["Access-Control-Allow-Credentials"] = "true"
        return resp

    @app.get("/", response_class=HTMLResponse)
    def home():
        r = HTMLResponse(
            '<script src="/static/app.js"></script><a href="/search?q=x">s</a>'
            '<a href="/item?id=1">i</a><a href="/login?next=/d">l</a><a href="/hello?name=b">h</a>'
        )
        r.set_cookie("session_id", "abc")
        return r

    @app.get("/search", response_class=HTMLResponse)
    def search(q: str = ""):
        return f"<p>Results for {q}</p>"

    @app.get("/item")
    def item(id: str = "1"):
        try:
            return {"rows": db.execute(f"select id from users where id = {id}").fetchall()}
        except Exception as e:  # noqa: BLE001
            return PlainTextResponse(f"sqlite3.OperationalError: {e}", status_code=500)

    @app.get("/login")
    def login(next: str = "/"):
        return RedirectResponse(next)

    @app.get("/hello", response_class=HTMLResponse)
    def hello(name: str = ""):
        rendered = re.sub(r"\{\{(\d+)\*(\d+)\}\}", lambda m: str(int(m[1]) * int(m[2])), name)
        return f"<p>Hello {rendered.replace('<', '&lt;')}</p>"

    @app.get("/.env")
    def env():
        return PlainTextResponse("DATABASE_URL=postgres://u:p@db/x\nSECRET_KEY=abc\n")

    @app.get("/static/app.js")
    def js():
        return PlainTextResponse(
            'const k="AKIA' + 'ABCDEFGHIJKLMNOP"; fetch("/api/users")',
            media_type="application/javascript",
        )

    @app.get("/api/users")
    def users():
        return [
            dict(zip(("id", "email", "password_hash"), r, strict=True))
            for r in db.execute("select * from users")
        ]

    return app


def _safe_app() -> FastAPI:
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    index = "<html><script src='/assets/m.js'></script><a href='/about'>a</a></html>"

    @app.middleware("http")
    async def mw(request: Request, call_next):
        r = await call_next(request)
        r.headers.update(
            {
                "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
                "X-Content-Type-Options": "nosniff",
                "Referrer-Policy": "no-referrer",
            }
        )
        return r

    @app.get("/api/me")
    def me():
        return JSONResponse({"error": "login required"}, status_code=401)

    @app.get("/assets/m.js")
    def js():
        return PlainTextResponse("fetch('/api/me')", media_type="application/javascript")

    @app.get("/{path:path}", response_class=HTMLResponse)
    def spa(path: str):
        return index

    return app


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture
def serve() -> Iterator:
    servers = []

    def start(app: FastAPI) -> int:
        port = _free_port()
        server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error"))
        threading.Thread(target=server.run, daemon=True).start()
        for _ in range(100):
            if server.started:
                break
            time.sleep(0.05)
        servers.append(server)
        return port

    yield start
    for server in servers:
        server.should_exit = True


def test_attack_finds_the_planted_bugs(serve):
    port = serve(_vulnerable_app())
    run = AttackRun(id="t", target="x", started_at=time.time())
    asyncio.run(run_attack(run, parse_target(f"http://localhost:{port}"), deadline_s=60))
    checks_found = {f.check for f in run.findings.values()}
    expected = {
        "sqli",
        "xss-reflected",
        "ssti",
        "open-redirect",
        "file-.env",
        "secret-aws",
        "api-sensitive-fields",
        "api-user-list",
        "cors-reflect",
        "cookie-httponly",
        "header-csp",
    }
    assert expected <= checks_found, expected - checks_found
    assert run.status == "done"
    assert run.summary()["grade"] == "F"


def test_well_configured_spa_is_clean(serve):
    port = serve(_safe_app())
    run = AttackRun(id="t", target="x", started_at=time.time())
    asyncio.run(run_attack(run, parse_target(f"http://127.0.0.1:{port}/"), deadline_s=60))
    assert run.status == "done"
    assert [f.check for f in run.findings.values()] == []
    assert run.summary()["grade"] == "A"


def test_nothing_listening_fails_with_a_clear_message():
    run = AttackRun(id="t", target="x", started_at=time.time())
    asyncio.run(run_attack(run, parse_target(f"http://127.0.0.1:{_free_port()}"), deadline_s=10))
    assert run.status == "failed"
    assert "Start your app first" in (run.error or "")


def test_attack_through_the_api(client, serve):
    port = serve(_vulnerable_app())
    r = client.post("/api/attack", json={"url": f"localhost:{port}"})
    assert r.status_code == 400 and r.json()["error"]["code"] == "confirm_required"
    r = client.post("/api/attack", json={"url": "http://example.com", "confirm_own_app": True})
    assert r.status_code == 400 and r.json()["error"]["code"] == "invalid_target"
    r = client.post("/api/attack", json={"url": f"localhost:{port}", "confirm_own_app": True})
    assert r.status_code == 202, r.text
    run_id = r.json()["id"]
    doc = {}
    for _ in range(200):
        doc = client.get(f"/api/attack/{run_id}").json()
        if doc["status"] != "running":
            break
        time.sleep(0.1)
    assert doc["status"] == "done", doc
    assert doc["grade"] == "F"
    assert any(f["check"] == "sqli" for f in doc["findings"])
    listed = client.get("/api/attack").json()["items"]
    assert listed[0]["id"] == run_id and "findings" not in listed[0]
    assert client.delete(f"/api/attack/{run_id}").status_code == 204
    assert client.get(f"/api/attack/{run_id}").status_code == 404


def test_attack_targets_lists_listeners(client):
    r = client.get("/api/attack/targets")
    assert r.status_code == 200
    assert isinstance(r.json()["items"], list)


def test_targets_hides_vibescan_on_its_real_port(client, monkeypatch):
    # The run scripts bind the first free port in 8000-8010, which settings.port may not know.
    # The picker must still recognise VibeScan's own port (the request's server port) and tag it,
    # so the UI hides it instead of offering to attack VibeScan itself.
    from app.network import local
    from app.network.local import LocalView
    from app.network.observations import Listener

    own_port = 80  # the TestClient serves on http://127.0.0.1 (port 80)
    view = LocalView(
        lan=(),
        listeners=(Listener("127.0.0.1", own_port, 1234, "python", "loopback", None),),
        listeners_source="psutil",
    )
    monkeypatch.setattr(local, "local_view", lambda settings: view)
    rows = client.get("/api/attack/targets").json()["items"]
    mine = next(r for r in rows if r["port"] == own_port)
    assert mine["own"]  # tagged as ours, so the UI hides it
    assert not mine.get("is_web")  # and we do not probe our own service


def test_specs_endpoint(client, monkeypatch):
    monkeypatch.setattr(sysinfo, "read_gpus", lambda ram: [])
    r = client.get("/api/system/specs")
    assert r.status_code == 200, r.text
    doc = r.json()
    assert doc["specs"]["ram_total_gb"] > 0
    assert doc["recommendation"]["model"] in (sysinfo.MODEL_7B, sysinfo.MODEL_SMALL)
    assert doc["pull"]["status"] == "idle"
    assert client.post("/api/system/models/pull", json={"model": "llama3:70b"}).status_code == 400


def test_local_ai_endpoint_caches_and_skips_honeypots(client, monkeypatch):
    from types import SimpleNamespace

    from app import localai
    from app.api import machine

    monkeypatch.setattr(machine, "_local_ai_cache", None)
    calls = []

    async def fake(url, places, skip):
        calls.append(set(skip))
        return {"items": [], "complete": True}

    monkeypatch.setattr(localai, "scan", fake)
    items = client.app.state.honeypots.items
    items["a"] = SimpleNamespace(config={"port": 8080})
    assert client.get("/api/system/local-ai").json() == {"items": [], "complete": True}
    client.get("/api/system/local-ai")
    assert len(calls) == 1 and 8080 in calls[0]  # a honeypot must not record VibeScan itself
    client.get("/api/system/local-ai?refresh=true")
    assert len(calls) == 2
    del items["a"]


def _weak_login_app():
    """An app whose login is broken every way: SQL bypass, a default password, no rate limit."""
    from fastapi import FastAPI
    from fastapi.responses import HTMLResponse, JSONResponse

    app = FastAPI()
    users = {"admin": "admin"}  # a default password
    FORM = (
        '<form method="post" action="/login">'
        '<input name="email"><input name="password" type="password"></form>'
    )

    @app.get("/", response_class=HTMLResponse)
    def home():
        return f"<a href='/login'>in</a>{FORM}"

    @app.get("/login", response_class=HTMLResponse)
    def login_page():
        return FORM

    @app.post("/login")
    async def login(request: Request):
        body = (await request.body()).decode()
        from urllib.parse import parse_qs

        form = parse_qs(body)
        user = form.get("email", [""])[0]
        pw = form.get("password", [""])[0]
        # The classic bug: user input concatenated into SQL, so ' OR '1'='1 logs in.
        if "'" in user and "OR" in user.upper():
            return JSONResponse({"token": "abc123", "role": "admin"})
        if users.get(user) == pw:
            return JSONResponse({"token": "abc123"})
        return JSONResponse({"error": "invalid"}, status_code=401)

    return app


def test_login_attacks(serve):
    port = serve(_weak_login_app())
    run = AttackRun(id="t", target="x", started_at=time.time())
    asyncio.run(run_attack(run, parse_target(f"http://127.0.0.1:{port}"), deadline_s=60))
    found = {f.check for f in run.findings.values()}
    assert "login-bypass" in found, found
    assert "login-default" in found, found
    assert "login-no-limit" in found, found
    assert run.status == "done"


def test_findings_collapse_and_fix_prompt():
    run = AttackRun(id="t", target="x", started_at=time.time())
    from app.network.attack.checks import Finding

    run.add(Finding("sqli", "SQL injection", "critical", "/a?id=1", "e", "d", "f"))
    run.add(Finding("sqli", "SQL injection", "critical", "/b?id=1", "e", "d", "f"))
    assert len(run.findings) == 1
    only = next(iter(run.findings.values()))
    assert only.also == ["/b?id=1"]
    doc = run.to_json()  # not done yet
    assert doc["fix_prompt"] is None
    run.status = "done"
    prompt = run.to_json()["fix_prompt"]
    assert "SQL injection" in prompt and "/a?id=1" in prompt and "/b?id=1" in prompt
