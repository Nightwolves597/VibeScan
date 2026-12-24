from __future__ import annotations

import json

import pytest

from app.ai.budget import review_num_predict
from tests.fakes.ollama import DIGEST_SMALL, FakeOllamaServer, tag
from tests.script_helpers import FakeOllama, closed_port, load_script, run_script

cal = load_script("calibrate")
TAG = "qwen2.5-coder:1.5b"
REVIEW_REPLY = '{"notes": [{"ref": 1, "explanation": "e", "fix": "f"}], "findings": []}'


def good_reply(**overrides) -> dict:
    doc = {
        "model": TAG,
        "created_at": "2026-10-16T12:00:00Z",
        "message": {"role": "assistant", "content": REVIEW_REPLY},
        "done": True,
        "done_reason": "stop",
        "total_duration": 5_000_000_000,
        "load_duration": 1_000_000_000,
        "prompt_eval_count": 40,
        "prompt_eval_duration": 1_000_000_000,
        "eval_count": 8,
        "eval_duration": 2_000_000_000,
    }
    doc.update(overrides)
    return doc


def test_build_request_matches_contract():
    req = cal.build_request(TAG, num_thread=3, nonce="0" * 16)
    assert req["model"] == TAG
    assert req["stream"] is False
    assert req["keep_alive"] == 0
    assert req["format"] == json.loads(cal.GRAMMAR_PATH.read_text(encoding="utf-8"))
    assert req["options"] == {
        "temperature": 0,
        "seed": 42,
        "num_ctx": 8192,
        "num_predict": 820,
        "num_thread": 3,
        "num_gpu": 0,
    }
    assert [m["role"] for m in req["messages"]] == ["system", "user"]
    assert "think" not in req and "tools" not in req
    assert cal.NUM_PREDICT == review_num_predict(1, 1)  # the backend's calibration call


def test_tokens_per_second_guards_bad_input():
    assert cal.tokens_per_second(8, 2_000_000_000) == 4.0
    assert cal.tokens_per_second(0, 2_000_000_000) == 0.0
    assert cal.tokens_per_second(8, 0) == 0.0
    assert cal.tokens_per_second(None, None) == 0.0
    assert cal.tokens_per_second("8", 1) == 0.0


def test_calibrate_prints_tok_s_and_writes_seed(tmp_path):
    with FakeOllama(chat_response=good_reply()) as fake:
        proc = run_script(
            "calibrate", "--url", fake.url, "--model", TAG, "--data-dir", str(tmp_path)
        )
    assert proc.returncode == 0, proc.stderr
    assert "GEN_TOK_S=4.0 PREFILL_TOK_S=40.0" in proc.stdout
    seed = json.loads((tmp_path / "settings.seed.json").read_text(encoding="utf-8"))
    assert seed["model_tag"] == TAG
    assert seed["gen_tok_s"] == 4.0
    assert seed["prefill_tok_s"] == 40.0
    assert seed["calibrated_at"].endswith("Z")
    assert seed["model_digest"] is None
    method, path, body = fake.requests[-1]
    assert (method, path) == ("POST", "/api/chat")
    assert body["stream"] is False
    assert body["options"]["num_gpu"] == 0
    assert body["format"]["required"] == ["notes", "findings"]


def test_seed_merge_keeps_other_keys(tmp_path):
    (tmp_path / "settings.seed.json").write_text(
        json.dumps({"ai_force_cpu": True, "gen_tok_s": 1.0}), encoding="utf-8"
    )
    cal.write_seed(
        tmp_path,
        {
            "model_tag": TAG,
            "gen_tok_s": 4.0,
            "prefill_tok_s": 40.0,
            "calibrated_at": "2026-10-16T12:00:00Z",
        },
    )
    seed = json.loads((tmp_path / "settings.seed.json").read_text(encoding="utf-8"))
    assert seed == {
        "ai_force_cpu": True,
        "model_tag": TAG,
        "gen_tok_s": 4.0,
        "prefill_tok_s": 40.0,
        "calibrated_at": "2026-10-16T12:00:00Z",
    }
    assert not (tmp_path / "settings.seed.json.tmp").exists()


def test_seed_merge_recovers_from_corrupt_file(tmp_path):
    (tmp_path / "settings.seed.json").write_text("{not json", encoding="utf-8")
    cal.write_seed(
        tmp_path, {"model_tag": TAG, "gen_tok_s": 4.0, "prefill_tok_s": 40.0, "calibrated_at": "x"}
    )
    assert (
        json.loads((tmp_path / "settings.seed.json").read_text(encoding="utf-8"))["model_tag"]
        == TAG
    )


def test_calibrate_rejects_non_json_reply(tmp_path):
    reply = good_reply(message={"role": "assistant", "content": "Sure! Everything is ok."})
    with FakeOllama(chat_response=reply) as fake:
        proc = run_script(
            "calibrate", "--url", fake.url, "--model", TAG, "--data-dir", str(tmp_path)
        )
    assert proc.returncode == 3
    assert "not valid JSON" in proc.stderr
    assert not (tmp_path / "settings.seed.json").exists()


def test_calibrate_missing_timing_exits_3_without_traceback(tmp_path):
    reply = good_reply(eval_duration=0)
    with FakeOllama(chat_response=reply) as fake:
        proc = run_script(
            "calibrate", "--url", fake.url, "--model", TAG, "--data-dir", str(tmp_path)
        )
    assert proc.returncode == 3
    assert "Traceback" not in proc.stderr
    assert "timing" in proc.stderr
    assert not (tmp_path / "settings.seed.json").exists()


def test_calibrate_ollama_error_payload_exits_3(tmp_path):
    with FakeOllama(
        chat_response={"error": "model 'qwen2.5-coder:1.5b' not found"}, chat_status=404
    ) as fake:
        proc = run_script(
            "calibrate", "--url", fake.url, "--model", TAG, "--data-dir", str(tmp_path)
        )
    assert proc.returncode == 3
    assert "not found" in proc.stderr


def test_calibrate_unreachable_exits_2(tmp_path):
    proc = run_script(
        "calibrate",
        "--url",
        f"http://127.0.0.1:{closed_port()}",
        "--model",
        TAG,
        "--data-dir",
        str(tmp_path),
        "--timeout",
        "2",
    )
    assert proc.returncode == 2
    assert "cannot reach Ollama" in proc.stderr


def test_model_argument_is_required():
    proc = run_script("calibrate")
    assert proc.returncode == 2
    assert "--model" in proc.stderr


def test_calibrate_rejects_a_reply_outside_the_grammar(tmp_path):
    reply = good_reply(message={"role": "assistant", "content": '{"ok": true}'})
    with FakeOllama(chat_response=reply) as fake:
        proc = run_script(
            "calibrate", "--url", fake.url, "--model", TAG, "--data-dir", str(tmp_path)
        )
    assert proc.returncode == 3
    assert "does not match the schema" in proc.stderr
    assert not (tmp_path / "settings.seed.json").exists()


def test_validate_reply_checks_required_keys_and_enums():
    cal.validate_reply(json.loads(REVIEW_REPLY))
    extra = {
        "line_start": 10,
        "line_end": 11,
        "snippet": "s",
        "category": "injection",
        "severity": "high",
        "cwe": "CWE-89",
        "title": "t",
        "explanation": "e",
        "fix": "f",
    }
    for bad in (
        {"notes": []},
        {"notes": [{"ref": "1", "explanation": "e", "fix": "f"}], "findings": []},
        {"notes": [], "findings": [extra]},
        [],
    ):
        with pytest.raises(cal.CalibrationError, match="does not match the schema"):
            cal.validate_reply(bad)
    cal.validate_reply({"notes": [], "findings": [{**extra, "severity": "medium"}]})


def test_model_digest_reads_tags_and_never_raises():
    with FakeOllamaServer(tags=[tag(TAG)]) as fake:
        assert cal.model_digest(fake.url, TAG) == DIGEST_SMALL
        assert cal.model_digest(fake.url, "qwen2.5-coder:7b") is None
    assert cal.model_digest(f"http://127.0.0.1:{closed_port()}", TAG) is None
