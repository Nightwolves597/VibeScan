"""A whole scan explained by something other than VibeScan's own Ollama models."""

import importlib.util

import pytest
from sqlalchemy import select

from app.ai import job, models
from app.ai.models import GIB
from app.db.models import FindingAi
from tests.ai_helpers import FAST, start_scan, wait_for_ai
from tests.conftest import FIXTURE_PROJECTS
from tests.fakes.ollama import tag
from tests.fakes.openai import FakeOpenAi
from tests.helpers import wait_for_scan, zip_project

needs_bandit = pytest.mark.skipif(
    importlib.util.find_spec("bandit") is None, reason="bandit not installed"
)


@pytest.fixture(autouse=True)
def fast_ai(monkeypatch):
    monkeypatch.setattr(job, "TIMEOUTS", FAST)
    monkeypatch.setattr(models, "available_ram", lambda: 64 * GIB)
    monkeypatch.setattr(models, "total_ram", lambda: 32 * GIB)


def _explained(client, session_factory, tmp_path):
    scan_id = start_scan(client, zip_project(tmp_path, FIXTURE_PROJECTS / "flask-vibe"))
    wait_for_scan(client, scan_id)
    run = wait_for_ai(session_factory, scan_id)
    with session_factory() as s:
        rows = s.scalars(select(FindingAi).where(FindingAi.scan_id == scan_id)).all()
    return run, rows


@needs_bandit
@pytest.mark.parametrize("style", ["lmstudio", "no_schema", "gpt4all"])
def test_another_app_explains_a_scan(fake_ollama, client, session_factory, tmp_path, style):
    with FakeOpenAi(style, ("dolphin-uncensored-8b",)) as fake:
        patch = {"ai_server": fake.url + "/v1", "model_tag": "dolphin-uncensored-8b"}
        assert client.patch("/api/settings", json=patch).json()["ai_server"] == fake.url
        health = client.get("/api/health").json()["ollama"]
        assert (health["ai_ready"], health["server"]) == (True, fake.url)
        status = client.get("/api/ai/status").json()
        assert (status["ready"], status["selected"]) == (True, "dolphin-uncensored-8b")
        assert [m["tag"] for m in status["models"]] == ["dolphin-uncensored-8b"]
        run, rows = _explained(client, session_factory, tmp_path)
    assert (run.status, run.reason, run.model) == ("done", None, "dolphin-uncensored-8b")
    assert any(r.verdict for r in rows) and any(r.explanation for r in rows)
    assert fake_ollama.chat_bodies() == []


@needs_bandit
def test_any_ollama_model_explains_a_scan(fake_ollama, client, session_factory, tmp_path):
    fake_ollama.tags = [tag("nomic-embed-text:latest"), tag("qwen3-abliterated:8b")]
    fake_ollama.show = {"qwen3-abliterated:8b": {"capabilities": ["completion", "thinking"]}}
    run, rows = _explained(client, session_factory, tmp_path)
    assert (run.status, run.model) == ("done", "qwen3-abliterated:8b")
    assert any(r.explanation for r in rows)
    assert all(body["think"] is False for body in fake_ollama.chat_bodies())


def test_a_stopped_app_is_named_as_the_problem(fake_ollama, client):
    with FakeOpenAi() as fake:
        client.patch("/api/settings", json={"ai_server": fake.url, "model_tag": "any-model"})
    health = client.get("/api/health").json()["ollama"]
    assert (health["reachable"], health["ai_reason"]) == (False, "server_unreachable")


def test_checking_an_address(client):
    with FakeOpenAi(models=("a", "b")) as fake:
        doc = client.post("/api/system/ai-server", json={"address": fake.url}).json()
        assert doc["server"] == fake.url and [m["name"] for m in doc["models"]] == ["a", "b"]
        fake.style = "needs_key"
        r = client.post("/api/system/ai-server", json={"address": fake.url})
        assert (r.status_code, r.json()["error"]["code"]) == (409, "needs_key")
    r = client.post("/api/system/ai-server", json={"address": fake.url})
    assert (r.status_code, r.json()["error"]["code"]) == (409, "no_answer")
    for address in ("http://192.168.0.9:1234", "nonsense nonsense", "http://127.0.0.1:80"):
        r = client.post("/api/system/ai-server", json={"address": address})
        assert (r.status_code, r.json()["error"]["code"]) == (422, "bad_address")


def test_specs_report_the_app_in_use(fake_ollama, client, monkeypatch):
    from app import sysinfo

    monkeypatch.setattr(sysinfo, "read_gpus", lambda ram: [])
    with FakeOpenAi(models=("gemma",)) as fake:
        client.patch("/api/settings", json={"ai_server": fake.url, "model_tag": "gemma"})
        doc = client.get("/api/system/specs").json()
    ai = doc["ai"]
    assert (ai["ready"], ai["active_model"], ai["server"]) == (True, "gemma", fake.url)
    assert ai["ollama_running"] and ai["installed"] == ["qwen2.5-coder:1.5b"]
