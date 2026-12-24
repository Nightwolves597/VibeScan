import json

import httpx
import respx
from fastapi.testclient import TestClient

from app.config import Settings
from app.db.settings_store import write_settings
from app.findings.categories import REAL_CATEGORIES
from app.main import create_app
from tests.helpers import stamp_schema_version
from tests.unit.test_semgrep_rules import make_rules

UI_HEADERS = {"X-VibeScan": "1"}
TAGS = {
    "models": [
        {"name": "qwen2.5-coder:7b", "model": "qwen2.5-coder:7b"},
        {"name": "llama3.2:3b", "model": "llama3.2:3b"},
    ]
}
SEMGREP_CAPS = {
    "semgrep": {"available": True, "version": "1.181.0", "reason": None},
    "bandit": {"available": False, "version": None},
    "written_at": "2026-10-16T12:00:00Z",
}
OLLAMA_M1 = ("reachable", "version", "model", "tok_s", "cpu_only")
SEMGREP_M1 = ("available", "version", "reason")


def pick(d: dict, keys: tuple[str, ...]) -> dict:
    return {k: d[k] for k in keys}


def start(settings: Settings) -> TestClient:
    return TestClient(create_app(settings), base_url="http://127.0.0.1", headers=UI_HEADERS)


def ollama_down(settings: Settings) -> respx.MockRouter:
    mock = respx.mock(base_url=settings.ollama_url, assert_all_called=False)
    mock.get("/api/version").mock(side_effect=httpx.ConnectError("connection refused"))
    return mock


def ollama_up(settings: Settings) -> respx.MockRouter:
    mock = respx.mock(base_url=settings.ollama_url, assert_all_called=False)
    mock.get("/api/version").mock(return_value=httpx.Response(200, json={"version": "0.40.5"}))
    mock.get("/api/tags").mock(return_value=httpx.Response(200, json=TAGS))
    show = {"details": {"family": "qwen2"}}
    mock.post("/api/show").mock(return_value=httpx.Response(200, json=show))
    return mock


def test_health_shape_when_ollama_down(client, settings, capabilities_file):
    with ollama_down(settings):
        r = client.get("/api/health")
    assert r.status_code == 200
    body = r.json()
    assert set(body) == {"status", "db", "schema_ok", "data_dir", "ollama", "semgrep", "bandit"}
    assert pick(body, ("status", "db", "schema_ok", "data_dir")) == {
        "status": "ok",
        "db": True,
        "schema_ok": True,
        "data_dir": str(settings.data_dir),
    }
    assert body["bandit"] == {"available": True, "version": "1.9.4"}


# M4 owns this test from here on (contract R43): the lanes fill in the ollama values.
def test_health_ollama_block_when_ollama_down(client, settings):
    with ollama_down(settings):
        ollama = client.get("/api/health").json()["ollama"]
    assert pick(ollama, OLLAMA_M1) == {
        "reachable": False,
        "version": None,
        "model": None,
        "tok_s": None,
        "cpu_only": True,
    }
    assert {"models", "version_ok", "ai_ready", "ai_reason"} <= set(ollama)
    assert isinstance(ollama["models"], list) and all(isinstance(m, str) for m in ollama["models"])
    assert ollama["version_ok"] in (None, True, False) and isinstance(ollama["ai_ready"], bool)
    assert ollama["ai_reason"] is None or isinstance(ollama["ai_reason"], str)


# M2 owns this test from here on (contract R43): the lanes fill in the semgrep values.
def test_health_semgrep_block_when_not_installed(client, settings):
    with ollama_down(settings):
        semgrep = client.get("/api/health").json()["semgrep"]
    assert pick(semgrep, SEMGREP_M1) == {
        "available": False,
        "version": None,
        "reason": "not installed",
    }
    assert {"rules_available", "rule_count", "rules_fetched_at"} <= set(semgrep)
    assert semgrep["rules_available"] in (None, True, False)
    assert semgrep["rule_count"] is None or isinstance(semgrep["rule_count"], int)
    assert semgrep["rules_fetched_at"] is None or isinstance(semgrep["rules_fetched_at"], str)


def test_health_reports_ollama_model_and_calibration(settings):
    seed = {"model_tag": "qwen2.5-coder:7b", "gen_tok_s": 23.5, "prefill_tok_s": 410}
    (settings.data_dir / "settings.seed.json").write_text(json.dumps(seed), encoding="utf-8")
    with start(settings) as c, ollama_up(settings):
        body = c.get("/api/health").json()
    assert pick(body["ollama"], OLLAMA_M1) == {
        "reachable": True,
        "version": "0.40.5",
        "model": "qwen2.5-coder:7b",
        "tok_s": 23.5,
        "cpu_only": True,
    }


def test_health_cpu_only_follows_ai_force_cpu(client, session_factory, settings):
    write_settings(session_factory, {"ai_force_cpu": False})
    with ollama_up(settings):
        assert client.get("/api/health").json()["ollama"]["cpu_only"] is False


def test_health_falls_back_to_installed_allow_listed_model(client, session_factory, settings):
    write_settings(session_factory, {"model_tag": "qwen2.5-coder:1.5b"})  # chosen, not installed
    with ollama_up(settings):
        assert client.get("/api/health").json()["ollama"]["model"] == "qwen2.5-coder:7b"


def test_health_when_schema_mismatch(settings):
    stamp_schema_version(settings.db_path, 99)
    with start(settings) as c, ollama_down(settings):
        r = c.get("/api/health")
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "degraded" and body["db"] is True and body["schema_ok"] is False
    assert body["ollama"]["cpu_only"] is True and body["ollama"]["tok_s"] is None
    assert body["bandit"] == {"available": True, "version": "1.9.4"}


def test_health_reflects_capabilities_file(settings, capabilities_file):
    capabilities_file.write_text(json.dumps(SEMGREP_CAPS), encoding="utf-8")
    with start(settings) as c, ollama_down(settings):
        body = c.get("/api/health").json()
    assert pick(body["semgrep"], SEMGREP_M1) == {
        "available": True,
        "version": "1.181.0",
        "reason": None,
    }
    assert body["bandit"] == {"available": False, "version": None}


def test_post_health_is_405_envelope(client):
    r = client.post("/api/health")
    assert r.status_code == 405
    err = r.json()["error"]
    assert err["code"] == "method_not_allowed" and "GET" in err["hint"]


def test_categories_are_twelve_in_order_with_bandit_detectors(client):
    r = client.get("/api/categories")
    assert r.status_code == 200
    items = r.json()
    assert [i["id"] for i in items] == [c.value for c in REAL_CATEGORIES]
    expected_keys = {"id", "label", "owasp", "description", "available", "detectors"}
    assert all(set(i) == expected_keys for i in items)
    by_id = {i["id"]: i for i in items}
    assert by_id["injection"]["label"] == "Injection / SQL injection"
    assert by_id["injection"]["owasp"] == "A03:2021"
    assert by_id["injection"]["detectors"] == ["bandit"] and by_id["injection"]["available"]
    assert {i["id"] for i in items if i["available"]} == {
        "injection",
        "xss_csrf_ssrf",
        "payload_svg",
        "jwt",
        "session",
        "dos",
        "exposure",
        "protocols",
        "rate_limit",
        "mfa",
        "api_auth",
    }
    assert by_id["rate_limit"]["available"] is True and by_id["rate_limit"]["detectors"] == [
        "analyzer"
    ]


def test_categories_add_semgrep_when_available(settings, capabilities_file, tmp_path, monkeypatch):
    capabilities_file.write_text(json.dumps(SEMGREP_CAPS), encoding="utf-8")
    rules = make_rules(tmp_path)
    monkeypatch.setattr(Settings, "rules_dir", property(lambda self: rules))
    with start(settings) as c:
        by_id = {i["id"]: i for i in c.get("/api/categories").json()}
    assert by_id["injection"]["detectors"] == ["semgrep"]
    assert by_id["api_auth"]["detectors"] == ["semgrep", "analyzer"]
    assert by_id["api_auth"]["available"]
    assert by_id["rate_limit"]["available"] is True and by_id["mfa"]["available"] is True
    assert by_id["email_auth"]["available"] is False and by_id["email_auth"]["detectors"] == []


def test_health_reports_rules_from_the_manifest(client, tmp_path, monkeypatch):
    rules = make_rules(tmp_path)
    monkeypatch.setattr(Settings, "rules_dir", property(lambda self: rules))
    semgrep = client.get("/api/health").json()["semgrep"]
    assert {"rules_available", "rule_count", "rules_fetched_at"} <= set(semgrep)  # R43
    assert semgrep["rules_available"] is True and semgrep["rule_count"] == 3
    assert isinstance(semgrep["rules_fetched_at"], str)
    assert semgrep["rules_fetched_at"].endswith("Z")


def test_health_reports_missing_rules_when_the_vendor_dir_is_gone(client, tmp_path, monkeypatch):
    rules = make_rules(tmp_path, vendor=False)
    monkeypatch.setattr(Settings, "rules_dir", property(lambda self: rules))
    semgrep = client.get("/api/health").json()["semgrep"]
    assert semgrep["rules_available"] is False
    assert semgrep["rule_count"] is None and semgrep["rules_fetched_at"] is None


def test_categories_count_semgrep_only_with_its_rules(
    settings, capabilities_file, tmp_path, monkeypatch
):
    capabilities_file.write_text(json.dumps(SEMGREP_CAPS), encoding="utf-8")
    ok, gone = make_rules(tmp_path / "ok"), make_rules(tmp_path / "gone", vendor=False)
    monkeypatch.setattr(Settings, "rules_dir", property(lambda self: ok))
    with start(settings) as c:
        api_auth = {i["id"]: i for i in c.get("/api/categories").json()}["api_auth"]
    assert api_auth["detectors"] == ["semgrep", "analyzer"] and api_auth["available"] is True
    monkeypatch.setattr(Settings, "rules_dir", property(lambda self: gone))
    with start(settings) as c:
        api_auth = {i["id"]: i for i in c.get("/api/categories").json()}["api_auth"]
    assert (api_auth["detectors"], api_auth["available"]) == (["analyzer"], True)


def test_categories_work_even_on_schema_mismatch(settings):
    stamp_schema_version(settings.db_path, 99)
    with start(settings) as c:
        assert len(c.get("/api/categories").json()) == 12
