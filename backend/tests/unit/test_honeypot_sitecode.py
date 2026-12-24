"""The generated website traps: every combination is complete, and the FastAPI one really works."""

from __future__ import annotations

import ast
import itertools
import json
from pathlib import Path

import pytest
from fastapi import FastAPI, Form, Request
from fastapi.testclient import TestClient

from app.honeypot import sitecode

TARGETS = ("express", "nextjs", "flask", "fastapi", "django", "php")
TRAPS = [set(c) for n in (1, 2, 3) for c in itertools.combinations(("login", "files", "form"), n)]


@pytest.mark.parametrize("target", TARGETS)
def test_every_combination_is_filled_in(target: str) -> None:
    for traps, response, visitor in itertools.product(
        TRAPS, ("watch", "block"), ("direct", "proxy", "cloudflare")
    ):
        built = sitecode.build(target, traps, response, visitor, 2222)
        assert built["files"] and built["notes"]
        main = built["files"][0]["code"]
        assert "#if" not in main and "#endif" not in main and "#else" not in main
        assert ("/admin-login" in main) == ("login" in traps)
        assert ("/backup.sql" in main) == ("files" in traps)
        assert ("website_url" in main) == ("form" in traps)
        assert ("403" in main or "Forbidden" in main) == (response == "block")
        assert ("cf-connecting-ip" in main.lower().replace("_", "-")) == (visitor == "cloudflare")
        for f in built["files"]:
            if f["name"].endswith(".py"):
                ast.parse(f["code"])


@pytest.mark.parametrize("response", ["watch", "slow", "block"])
def test_ssh_script(response: str) -> None:
    built = sitecode.build("ssh", set(), response, "direct", 22)
    code = built["files"][0]["code"]
    ast.parse(code)
    assert "PORT = 22\n" in code
    assert ("BLOCK_SECONDS" in code) == (response == "block")
    assert ("SLOW_SECONDS" in code) == (response == "slow")
    assert "lock yourself out" in built["notes"][0]


def test_fastapi_traps_catch_log_and_block(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    code = sitecode.build("fastapi", {"login", "files", "form"}, "block", "proxy", 2222)
    trap: dict = {}
    exec(code["files"][0]["code"], trap)  # noqa: S102 - our own generated code
    site = FastAPI()
    trap["protect"](site)

    @site.get("/")
    def home() -> str:
        return "home"

    @site.post("/contact")
    async def contact(request: Request, website_url: str = Form("")) -> dict:
        return {"bot": trap["caught"](request, website_url)}

    client = TestClient(site)

    def by(ip: str) -> dict[str, str]:
        return {"X-Forwarded-For": f"1.1.1.1, {ip}"}

    assert client.post("/contact", data={"website_url": ""}, headers=by("9.9.9.9")).json() == {
        "bot": False
    }
    assert client.post("/contact", data={"website_url": "x"}, headers=by("9.9.9.9")).json() == {
        "bot": True
    }
    assert "DB_PASSWORD" in client.get("/.env", headers=by("8.8.8.8")).text
    assert "Admin login" in client.get("/admin-login", headers=by("8.8.8.8")).text
    login = {"username": "root", "password": "real-secret"}
    assert "Wrong" in client.post("/admin-login", data=login, headers=by("8.8.8.8")).text
    assert client.get("/", headers=by("8.8.8.8")).status_code == 403
    assert client.get("/", headers=by("9.9.9.9")).status_code == 200
    for _ in range(5):  # a private address may be your own proxy: never blocked
        client.get("/.env", headers=by("10.0.0.2"))
    assert client.get("/", headers=by("10.0.0.2")).status_code == 200

    log = (tmp_path / "honeypot.log").read_text("utf-8")
    assert "real-secret" not in log
    hits = [json.loads(line) for line in log.splitlines()]
    assert [h["trap"] for h in hits[:4]] == ["form", "file", "login", "login"]
    assert hits[3]["username"] == "root" and hits[3]["ip"] == "8.8.8.8"
