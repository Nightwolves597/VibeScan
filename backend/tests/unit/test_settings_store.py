import json
import logging
from datetime import UTC, datetime

import pytest
from sqlalchemy import select

from app.db.models import Setting
from app.db.session import SessionFactory, init_db, make_engine
from app.db.settings_store import (
    SEED_KEYS,
    SETTINGS_DEFAULTS,
    read_settings,
    seed_settings_if_empty,
    write_settings,
)


@pytest.fixture
def factory(tmp_path):
    engine = make_engine(tmp_path / "t.db")
    init_db(engine)
    yield SessionFactory(engine)
    engine.dispose()


def rows(factory) -> dict[str, str]:
    with factory() as s:
        return {row.key: row.value_json for row in s.scalars(select(Setting))}


def test_defaults_when_table_is_empty(factory):
    assert SETTINGS_DEFAULTS == {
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
        "network_allowlist": [],
    }
    assert read_settings(factory) == SETTINGS_DEFAULTS
    assert rows(factory) == {}


def test_write_subset_persists_and_merges_with_defaults(factory):
    merged = write_settings(factory, {"ai_force_cpu": False, "retention_hours": 48})
    assert merged == {**SETTINGS_DEFAULTS, "ai_force_cpu": False, "retention_hours": 48}
    assert read_settings(factory) == merged
    assert rows(factory) == {"ai_force_cpu": "false", "retention_hours": "48"}
    with factory() as s:
        assert s.get(Setting, "ai_force_cpu").updated_at.tzinfo is UTC


def test_write_null_and_overwrite(factory):
    write_settings(factory, {"model_tag": "qwen2.5-coder:7b"})
    assert read_settings(factory)["model_tag"] == "qwen2.5-coder:7b"
    write_settings(factory, {"model_tag": None})
    assert read_settings(factory)["model_tag"] is None
    assert rows(factory)["model_tag"] == "null"


def test_extra_keys_round_trip(factory):
    write_settings(factory, {"gen_tok_s": 23.5})
    assert read_settings(factory)["gen_tok_s"] == 23.5


def test_seed_imports_once(factory, tmp_path):
    seed = tmp_path / "settings.seed.json"
    seed.write_text(
        json.dumps({"model_tag": "qwen2.5-coder:7b", "gen_tok_s": 23.5, "prefill_tok_s": 410}),
        encoding="utf-8",
    )
    assert SEED_KEYS == ("model_tag", "gen_tok_s", "prefill_tok_s")
    assert seed_settings_if_empty(factory, seed) is True
    values = read_settings(factory)
    assert values["model_tag"] == "qwen2.5-coder:7b"
    assert values["gen_tok_s"] == 23.5 and values["prefill_tok_s"] == 410.0
    seed.write_text(json.dumps({"model_tag": "qwen2.5-coder:1.5b"}), encoding="utf-8")
    assert seed_settings_if_empty(factory, seed) is False  # model_tag row exists: never re-seeded
    assert read_settings(factory)["model_tag"] == "qwen2.5-coder:7b"


def test_seed_skipped_when_user_already_chose_a_model(factory, tmp_path):
    write_settings(factory, {"model_tag": None})  # explicit "no model" counts as a choice
    seed = tmp_path / "settings.seed.json"
    seed.write_text(json.dumps({"model_tag": "qwen2.5-coder:7b"}), encoding="utf-8")
    assert seed_settings_if_empty(factory, seed) is False
    assert read_settings(factory)["model_tag"] is None


def test_seed_missing_file_is_ignored(factory, tmp_path):
    assert seed_settings_if_empty(factory, tmp_path / "nope.json") is False
    assert rows(factory) == {}


@pytest.mark.parametrize("payload", [b"{truncated", b"[]", b"null", b"", b"\xff\xfe", b'"str"'])
def test_seed_corrupt_file_is_ignored(factory, tmp_path, payload):
    seed = tmp_path / "settings.seed.json"
    seed.write_bytes(payload)
    assert seed_settings_if_empty(factory, seed) is False
    assert rows(factory) == {}


def test_seed_ignores_wrong_types_and_unknown_models(factory, tmp_path):
    seed = tmp_path / "settings.seed.json"
    seed.write_text(
        json.dumps({"model_tag": 5, "gen_tok_s": "fast", "prefill_tok_s": True, "other": 1}),
        encoding="utf-8",
    )
    assert seed_settings_if_empty(factory, seed) is False
    assert rows(factory) == {}
    seed.write_text(json.dumps({"model_tag": "llama3.2:3b", "gen_tok_s": 9}), encoding="utf-8")
    assert seed_settings_if_empty(factory, seed) is True
    assert rows(factory) == {"gen_tok_s": "9.0"}


def test_write_settings_refreshes_updated_at_on_update(factory, monkeypatch):
    write_settings(factory, {"ai_force_cpu": False})
    later = datetime(2030, 1, 1, 12, 0, tzinfo=UTC)
    monkeypatch.setattr("app.db.settings_store.utcnow", lambda: later)
    write_settings(factory, {"ai_force_cpu": True})
    with factory() as s:
        assert s.get(Setting, "ai_force_cpu").updated_at == later


def test_seed_deeply_nested_json_is_ignored(factory, tmp_path, caplog):
    seed = tmp_path / "settings.seed.json"
    seed.write_text("[" * 100_000, encoding="utf-8")
    with caplog.at_level(logging.WARNING, logger="vibescan.settings"):
        assert seed_settings_if_empty(factory, seed) is False
    assert rows(factory) == {}
    assert any("Ignoring unreadable" in r.getMessage() for r in caplog.records)
