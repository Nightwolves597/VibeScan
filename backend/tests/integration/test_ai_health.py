from app.config import get_settings
from tests.fakes.ollama import tag
from tests.script_helpers import closed_port

OLLAMA_TYPES = {
    "reachable": bool,
    "version": (str, type(None)),
    "model": (str, type(None)),
    "tok_s": (float, type(None)),
    "cpu_only": bool,
    "models": list,
    "version_ok": (bool, type(None)),
    "ai_ready": bool,
    "ai_reason": (str, type(None)),
}


def _ollama_block(c) -> dict:
    o = c.get("/api/health").json()["ollama"]  # only the ollama block is asserted (R43)
    for key, kind in OLLAMA_TYPES.items():
        assert key in o and isinstance(o[key], kind), key
    return o


def test_health_reports_ai_readiness(fake_ollama, client):
    o = _ollama_block(client)
    assert (o["models"], o["version_ok"], o["ai_ready"], o["ai_reason"]) == (
        ["qwen2.5-coder:1.5b"],
        True,
        True,
        None,
    )
    fake_ollama.version = "0.34.3"
    o = _ollama_block(client)
    assert (o["version"], o["version_ok"], o["ai_ready"], o["ai_reason"]) == (
        "0.34.3",
        False,
        False,
        "ollama_outdated",
    )


def test_health_without_ollama(tmp_data_dir, monkeypatch):
    monkeypatch.setenv("VIBESCAN_OLLAMA_URL", f"http://127.0.0.1:{closed_port()}")
    get_settings.cache_clear()
    from fastapi.testclient import TestClient

    from app.main import create_app

    with TestClient(
        create_app(get_settings()), base_url="http://127.0.0.1", headers={"X-VibeScan": "1"}
    ) as c:
        o = _ollama_block(c)
    assert (o["reachable"], o["models"], o["ai_ready"], o["ai_reason"]) == (
        False,
        [],
        False,
        "ollama_unreachable",
    )


def test_health_lists_every_model_that_can_write(fake_ollama, client):
    fake_ollama.tags = [tag("llama3:8b"), tag("qwen2.5-coder:1.5b"), tag("nomic-embed-text:latest")]
    o = _ollama_block(client)
    assert (o["models"], o["model"]) == (["llama3:8b", "qwen2.5-coder:1.5b"], "qwen2.5-coder:1.5b")
    fake_ollama.tags = [tag("llama3:8b")]
    o = _ollama_block(client)
    assert (o["model"], o["ai_ready"], o["ai_reason"]) == ("llama3:8b", True, None)
    fake_ollama.tags = [tag("nomic-embed-text:latest")]
    o = _ollama_block(client)
    assert (o["models"], o["ai_ready"], o["ai_reason"]) == ([], False, "model_missing")
