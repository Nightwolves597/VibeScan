from app.ai import calibrate, prompts
from app.ai.budget import Speeds
from app.db.settings_store import read_settings, write_settings
from app.jobs.cancel import CancelToken
from app.jobs.hooks import JobContext
from tests.fakes.ollama import DIGEST_SMALL, Garbage, Stream
from tests.script_helpers import load_script

cal_script = load_script("calibrate")


def _jctx(sf, settings):
    return JobContext(
        kind="ai_calibrate",
        key="ai:calibrate",
        session_factory=sf,
        settings=settings,
        cancel=CancelToken(),
    )


async def test_calibration_job_measures_and_stores(fake_ollama, sf, settings):
    await calibrate.run_calibrate_job("ai:calibrate", _jctx(sf, settings))
    v = read_settings(sf)
    assert (v["gen_tok_s"], v["prefill_tok_s"], v["calibrated_model_tag"], v["model_digest"]) == (
        12.0,
        200.0,
        "qwen2.5-coder:1.5b",
        DIGEST_SMALL,
    )
    assert v["calibrated_at"].endswith("Z") and calibrate.last_error is None
    body = fake_ollama.chat_bodies()[-1]
    assert body["options"]["num_predict"] == 820 and body["format"]["required"] == [
        "notes",
        "findings",
    ]
    assert fake_ollama.paths()[-1] == ("POST", "/api/generate")


async def test_a_bad_reply_records_the_error_and_writes_nothing(fake_ollama, sf, settings):
    fake_ollama.push(Garbage())
    await calibrate.run_calibrate_job("ai:calibrate", _jctx(sf, settings))
    assert calibrate.last_error == "invalid_json" and "calibrated_at" not in read_settings(sf)
    assert fake_ollama.paths()[-1] == ("POST", "/api/generate")


async def test_a_good_run_after_a_bad_one_clears_the_error(fake_ollama, sf, settings):
    fake_ollama.push(Garbage())
    await calibrate.run_calibrate_job("ai:calibrate", _jctx(sf, settings))
    assert calibrate.last_error is not None
    await calibrate.run_calibrate_job("ai:calibrate", _jctx(sf, settings))
    assert calibrate.last_error is None


async def test_low_memory_stops_before_any_generation(fake_ollama, sf, settings, monkeypatch):
    monkeypatch.setattr(calibrate.models, "available_ram", lambda: 0)
    await calibrate.run_calibrate_job("ai:calibrate", _jctx(sf, settings))
    assert calibrate.last_error == "low_memory"
    assert fake_ollama.chat_bodies() == [] and "calibrated_at" not in read_settings(sf)


async def test_an_unreachable_ollama_is_recorded(sf, settings, monkeypatch, tmp_path):
    from tests.script_helpers import closed_port

    unreachable = settings.model_copy(update={"ollama_url": f"http://127.0.0.1:{closed_port()}"})
    await calibrate.run_calibrate_job("ai:calibrate", _jctx(sf, unreachable))
    assert calibrate.last_error == "ollama_unreachable"


def test_fold_speeds_ema_on_the_same_model_and_replace_on_another(sf):
    write_settings(
        sf,
        {"calibrated_model_tag": "qwen2.5-coder:1.5b", "gen_tok_s": 10.0, "prefill_tok_s": 100.0},
    )
    calibrate.fold_speeds(sf, "qwen2.5-coder:1.5b", None, Speeds(20.0, 200.0))
    assert calibrate.stored_speeds(read_settings(sf), "qwen2.5-coder:1.5b") == (
        Speeds(13.0, 130.0),
        True,
    )
    calibrate.fold_speeds(sf, "qwen2.5-coder:7b", "sha256:7", Speeds(5.0, 50.0))
    v = read_settings(sf)
    assert (v["calibrated_model_tag"], v["gen_tok_s"], v["model_digest"]) == (
        "qwen2.5-coder:7b",
        5.0,
        "sha256:7",
    )
    assert calibrate.stored_speeds(v, "qwen2.5-coder:1.5b") == (Speeds(12.0, 120.0), False)


def test_script_renderer_is_byte_equal_to_the_backend():
    r = prompts.render_warmup("0123456789abcdef")
    assert cal_script.render_prompt("0123456789abcdef") == (r.system, r.user)


async def test_a_reply_without_timing_is_recorded_as_no_timing(fake_ollama, sf, settings):
    reply = '{"notes": [{"ref": 1, "explanation": "e", "fix": "f"}], "findings": []}'
    fake_ollama.push(Stream(reply, eval_duration=0))
    await calibrate.run_calibrate_job("ai:calibrate", _jctx(sf, settings))
    assert calibrate.last_error == "no_timing" and "calibrated_at" not in read_settings(sf)
