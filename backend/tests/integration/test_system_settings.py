import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.db.session import SCHEMA_HINT
from app.db.settings_store import read_settings, write_settings
from app.main import create_app
from tests.helpers import stamp_schema_version

UI_HEADERS = {"X-VibeScan": "1"}
DEFAULTS = {
    "model_tag": None,
    "ai_server": None,
    "ai_force_cpu": True,
    "allow_dns_live": False,
    "ai_time_budget_min": 10,
    "retention_hours": 24,
    "theme": "system",
    "glass": "floating",
    "display_name": "",
    "network_enabled": True,
}


def start(settings: Settings) -> TestClient:
    return TestClient(create_app(settings), base_url="http://127.0.0.1", headers=UI_HEADERS)


def test_get_returns_defaults_and_only_contract_keys(client, session_factory):
    assert client.get("/api/settings").json() == DEFAULTS
    write_settings(session_factory, {"gen_tok_s": 23.5})  # calibration data is not a user setting
    assert client.get("/api/settings").json() == DEFAULTS


def test_patch_subset_is_persisted_and_returned_in_full(client, session_factory):
    r = client.patch("/api/settings", json={"ai_force_cpu": False, "ai_time_budget_min": 25})
    assert r.status_code == 200
    assert r.json() == {**DEFAULTS, "ai_force_cpu": False, "ai_time_budget_min": 25}
    assert client.get("/api/settings").json() == r.json()
    stored = read_settings(session_factory)
    assert stored["ai_force_cpu"] is False and stored["ai_time_budget_min"] == 25
    assert stored["retention_hours"] == 24  # untouched keys stay at defaults


def test_patch_model_tag_set_and_clear(client):
    r = client.patch("/api/settings", json={"model_tag": "qwen2.5-coder:1.5b"})
    assert r.json()["model_tag"] == "qwen2.5-coder:1.5b"
    r = client.patch("/api/settings", json={"model_tag": None})
    assert r.status_code == 200 and r.json()["model_tag"] is None
    assert client.get("/api/settings").json()["model_tag"] is None


def test_settings_survive_restart(settings):
    with start(settings) as c:
        assert c.patch("/api/settings", json={"retention_hours": 72}).status_code == 200
    with start(settings) as c:
        assert c.get("/api/settings").json()["retention_hours"] == 72


@pytest.mark.parametrize(
    "body",
    [
        {"model_tag": ""},
        {"ai_server": "https://api.openai.com/v1"},
        {"ai_time_budget_min": 0},
        {"retention_hours": 1000},
        {"bogus": 1},
        {"ai_force_cpu": "yes"},
        {"retention_hours": None},
        {"ai_force_cpu": None},
        {"allow_dns_live": None},
        {"ai_time_budget_min": None},
        {"retention_hours": True},
        {"retention_hours": "7"},
        {"ai_time_budget_min": False},
        {"theme": "sepia"},
        {"theme": None},
        {"glass": "on"},
        {"glass": None},
        {"display_name": None},
        {"display_name": "x" * 41},
        {"display_name": "Ali\u202e"},
        {"display_name": "Ali\u200dX"},
        {"display_name": "\U0001f680" * 41},
        {"display_name": 7},
    ],
)
def test_patch_rejects_invalid_values_with_422(client, body):
    r = client.patch("/api/settings", json=body)
    assert r.status_code == 422
    assert r.json()["error"]["code"] == "validation_error"
    assert client.get("/api/settings").json() == DEFAULTS  # nothing persisted


def test_patch_accepts_plain_integers(client):
    r = client.patch("/api/settings", json={"retention_hours": 7})
    assert r.status_code == 200 and r.json()["retention_hours"] == 7


def test_patch_empty_body_is_422_with_key_list(client):
    r = client.patch("/api/settings", json={})
    assert r.status_code == 422
    err = r.json()["error"]
    assert err["code"] == "validation_error" and "model_tag" in err["hint"]
    assert "network_enabled" in err["hint"] and "network_allowlist" not in err["hint"]


def test_patch_needs_client_header_and_json_content_type(client):
    r = client.patch("/api/settings", json={"retention_hours": 2}, headers={"X-VibeScan": "0"})
    assert r.status_code == 403 and r.json()["error"]["code"] == "missing_client_header"
    r = client.patch(
        "/api/settings",
        content=b"retention_hours=2",
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    assert r.status_code == 415 and r.json()["error"]["code"] == "unsupported_media_type"
    assert client.get("/api/settings").json()["retention_hours"] == 24


def test_settings_endpoints_return_503_on_schema_mismatch(settings):
    stamp_schema_version(settings.db_path, 99)
    with start(settings) as c:
        responses = [c.get("/api/settings"), c.patch("/api/settings", json={"retention_hours": 2})]
    for r in responses:
        assert r.status_code == 503
        err = r.json()["error"]
        assert err["code"] == "schema_mismatch" and err["hint"] == SCHEMA_HINT and err["message"]


def test_corrupt_seed_file_does_not_break_startup(settings):
    seed = settings.data_dir / "settings.seed.json"
    seed.write_bytes(b'{"model_tag": "qwen2.5-coder:7b", "gen_tok_s": 2')  # killed mid-write
    with start(settings) as c:
        assert c.app.state.schema_ok is True
        assert c.get("/api/settings").json() == DEFAULTS


def test_patch_appearance_settings(client):
    r = client.patch("/api/settings", json={"theme": "dark", "glass": "everywhere"})
    assert r.status_code == 200
    assert r.json() == {**DEFAULTS, "theme": "dark", "glass": "everywhere"}
    for theme in ("system", "light", "dark"):
        assert client.patch("/api/settings", json={"theme": theme}).json()["theme"] == theme
    for glass in ("off", "floating", "everywhere"):
        assert client.patch("/api/settings", json={"glass": glass}).json()["glass"] == glass


def test_display_name_is_trimmed_limited_and_clearable(client, session_factory):
    r = client.patch("/api/settings", json={"display_name": "   Ali   "})
    assert r.status_code == 200 and r.json()["display_name"] == "Ali"
    assert read_settings(session_factory)["display_name"] == "Ali"
    padded = "  " + "y" * 40 + "  "  # 44 chars, 40 after trimming
    assert client.patch("/api/settings", json={"display_name": padded}).status_code == 200
    assert (
        client.patch("/api/settings", json={"display_name": "Ümer \U0001f680"}).status_code == 200
    )
    assert client.patch("/api/settings", json={"display_name": ""}).json()["display_name"] == ""
    astral = "\U0001f680" * 40  # 40 code points, 80 UTF-16 units
    r = client.patch("/api/settings", json={"display_name": astral})
    assert r.json()["display_name"] == astral


def test_network_enabled_round_trips_and_turning_it_off_kills_network_sessions(
    client, session_factory, monkeypatch
):
    from app import netpolicy

    assert client.get("/api/settings").json()["network_enabled"] is True
    calls = []

    def record(reason, **kw):
        calls.append((reason, kw))
        return 0

    monkeypatch.setattr(netpolicy, "kill_all", record)
    r = client.patch("/api/settings", json={"network_enabled": False})
    assert r.status_code == 200 and r.json()["network_enabled"] is False
    assert calls == [("disabled", {"kind": "network"})]
    r = client.patch("/api/settings", json={"network_enabled": True})
    assert r.status_code == 200 and r.json()["network_enabled"] is True
    assert len(calls) == 1  # turning it on kills nothing
    assert client.patch("/api/settings", json={"network_enabled": None}).status_code == 422
    assert client.patch("/api/settings", json={"network_enabled": "no"}).status_code == 422
    assert client.patch("/api/settings", json={"network_allowlist": ["x"]}).status_code == 422
    assert read_settings(session_factory)["network_allowlist"] == []
    assert "network_allowlist" not in client.get("/api/settings").json()
