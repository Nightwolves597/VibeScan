import json

from app.db.settings_store import read_settings, seed_settings_if_empty, write_settings

SEED = {
    "model_tag": "qwen2.5-coder:1.5b",
    "gen_tok_s": 12.5,
    "prefill_tok_s": 150.0,
    "calibrated_at": "2026-10-30T12:00:00Z",
    "model_digest": "sha256:" + "15" * 32,
}


def _seed(tmp_path, **kw):
    path = tmp_path / "settings.seed.json"
    path.write_text(json.dumps({**SEED, **kw}), encoding="utf-8")
    return path


def test_first_import_takes_the_calibration_keys(sf, tmp_path):
    assert seed_settings_if_empty(sf, _seed(tmp_path)) is True
    v = read_settings(sf)
    assert (v["model_tag"], v["calibrated_model_tag"], v["gen_tok_s"], v["calibrated_at"]) == (
        "qwen2.5-coder:1.5b",
        "qwen2.5-coder:1.5b",
        12.5,
        "2026-10-30T12:00:00Z",
    )
    assert v["model_digest"] == SEED["model_digest"]


def test_a_newer_seed_refreshes_speeds_but_never_the_chosen_model(sf, tmp_path):
    write_settings(sf, {"model_tag": "qwen2.5-coder:7b", "calibrated_at": "2026-10-29T08:00:00Z"})
    assert seed_settings_if_empty(sf, _seed(tmp_path)) is True
    v = read_settings(sf)
    assert (v["model_tag"], v["gen_tok_s"], v["calibrated_at"]) == (
        "qwen2.5-coder:7b",
        12.5,
        "2026-10-30T12:00:00Z",
    )
    assert v["calibrated_model_tag"] == "qwen2.5-coder:1.5b"
    older = _seed(tmp_path, gen_tok_s=1.0, calibrated_at="2026-10-01T00:00:00Z")
    assert seed_settings_if_empty(sf, older) is False
    assert seed_settings_if_empty(sf, _seed(tmp_path, calibrated_at="garbage")) is False
    assert read_settings(sf)["gen_tok_s"] == 12.5


def test_a_seed_is_imported_when_no_calibration_is_stored(sf, tmp_path):
    write_settings(sf, {"model_tag": "qwen2.5-coder:7b"})
    assert seed_settings_if_empty(sf, _seed(tmp_path)) is True
    assert read_settings(sf)["prefill_tok_s"] == 150.0


def test_the_same_seed_is_not_imported_twice(sf, tmp_path):
    write_settings(sf, {"model_tag": "qwen2.5-coder:7b"})
    assert seed_settings_if_empty(sf, _seed(tmp_path)) is True
    assert seed_settings_if_empty(sf, _seed(tmp_path)) is False
