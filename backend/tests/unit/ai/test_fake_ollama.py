import json
import threading
import time

import httpx
import pytest

from tests.fakes.ollama import (
    DIGEST_SMALL,
    Drop,
    FakeOllamaServer,
    Garbage,
    Stall,
    Stream,
    build,
    chatty,
    happy,
    tag,
)
from tests.script_helpers import FakeOllama

TRIAGE_FMT = {"type": "object", "required": ["items"], "properties": {}}
REVIEW_FMT = {"type": "object", "required": ["notes", "findings"], "properties": {}}
PROMPT = (
    "REF 1: bandit rule B608 (CWE-89) severity high: SQL at lines 12-13\n"
    "REF 2: bandit rule B105 (CWE-259) severity low: password at lines 30-30\n"
)


def _chat(url, body, timeout=5.0):
    out = []
    with httpx.Client(trust_env=False, timeout=timeout) as c:
        with c.stream("POST", f"{url}/api/chat", json=body) as r:
            for line in r.iter_lines():
                if line:
                    out.append(json.loads(line))
    return out


def test_stream_splits_content_and_ends_with_stats():
    with FakeOllamaServer() as fake:
        fake.push(Stream('{"items": []}', chunks=4, eval_count=7))
        lines = _chat(fake.url, {"model": "m", "stream": True, "messages": []})
    assert "".join(x["message"]["content"] for x in lines) == '{"items": []}'
    assert len(lines) == 5 and lines[-1]["done"] is True
    assert (lines[-1]["eval_count"], lines[-1]["done_reason"]) == (7, "stop")


def test_pushed_scripts_run_before_the_responder():
    with FakeOllamaServer() as fake:
        fake.push(Garbage())
        with httpx.Client(trust_env=False) as c:
            first = c.post(f"{fake.url}/api/chat", json={"format": TRIAGE_FMT, "messages": []}).text
        second = _chat(
            fake.url, {"format": TRIAGE_FMT, "messages": [{"role": "user", "content": PROMPT}]}
        )
    assert first.startswith("<html>")
    assert len(json.loads("".join(x["message"]["content"] for x in second))["items"]) == 2


def test_happy_answers_every_triage_ref_with_a_line_it_was_shown():
    body = {"format": TRIAGE_FMT, "messages": [{"role": "user", "content": PROMPT}]}
    items = json.loads(happy(body).content)["items"]
    assert [(i["ref"], i["evidence_line"], i["verdict"]) for i in items] == [
        (1, 12, "likely_real"),
        (2, 30, "likely_real"),
    ]


def test_happy_review_writes_one_note_per_ref_and_no_extras():
    body = {"format": REVIEW_FMT, "messages": [{"role": "user", "content": PROMPT}]}
    doc = json.loads(happy(body).content)
    assert [n["ref"] for n in doc["notes"]] == [1, 2] and doc["findings"] == []


def test_stall_sends_one_chunk_then_goes_silent():
    with FakeOllamaServer() as fake:
        fake.push(Stall(5))
        t = time.monotonic()
        with pytest.raises(httpx.ReadTimeout):
            _chat(fake.url, {"messages": []}, timeout=httpx.Timeout(5, read=0.3))
        assert time.monotonic() - t < 2


def test_drop_closes_the_connection_mid_stream():
    with FakeOllamaServer() as fake:
        fake.push(Drop(after_chunks=1))
        with pytest.raises((httpx.RemoteProtocolError, httpx.ReadError)):
            _chat(fake.url, {"messages": []})


def test_requests_and_peak_concurrency_are_recorded():
    with FakeOllamaServer() as fake:
        fake.push(Stream("{}", chunks=4, delay_s=0.05), Stream("{}", chunks=4, delay_s=0.05))
        threads = [
            threading.Thread(target=_chat, args=(fake.url, {"messages": []})) for _ in range(2)
        ]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
    assert fake.peak_chat_streams == 2  # the fake allows overlap; the client must not (M4-B02)
    assert fake.paths() == [("POST", "/api/chat"), ("POST", "/api/chat")]


def test_defaults_and_scenarios():
    with FakeOllamaServer() as fake:
        models = httpx.get(f"{fake.url}/api/tags", trust_env=False).json()["models"]
    assert models == [tag("qwen2.5-coder:1.5b")] and models[0]["digest"] == DIGEST_SMALL
    with build("outdated") as old:
        assert httpx.get(f"{old.url}/api/version", trust_env=False).json() == {"version": "0.34.3"}
        assert old.url.startswith("http://127.0.0.1:")


def test_fake_ollama_fixture_points_settings_at_the_fake(fake_ollama, settings):
    assert settings.ollama_url == fake_ollama.url


def test_script_wrapper_keeps_its_contract():
    with FakeOllama(chat_response={"message": {"content": "{}"}}, tags=["x:1b"]) as fake:
        with httpx.Client(trust_env=False) as c:
            assert c.get(f"{fake.url}/api/tags").json() == {
                "models": [{"name": "x:1b", "model": "x:1b"}]
            }
            assert c.post(f"{fake.url}/api/chat", json={"stream": False}).json() == {
                "message": {"content": "{}"}
            }
    assert fake.requests[-1] == ("POST", "/api/chat", {"stream": False})


def _chatty_body(fmt: dict, num_predict: int) -> dict:
    return {
        "format": fmt,
        "messages": [{"role": "user", "content": PROMPT}],
        "options": {"num_predict": num_predict},
    }


def test_chatty_writes_indented_json_cut_by_the_grammar_caps_and_num_predict():
    capped = {
        "type": "object",
        "required": ["items"],
        "properties": {
            "items": {
                "type": "array",
                "maxItems": 1,
                "items": {"properties": {"reason": {"type": "string", "maxLength": 50}}},
            }
        },
    }
    whole = chatty(_chatty_body(capped, 10_000))
    doc = json.loads(whole.content)
    assert whole.done_reason == "stop" and whole.content.startswith('{\n  "items": [\n')
    assert len(doc["items"]) == 1 and len(doc["items"][0]["reason"]) == 50
    assert len(doc["items"][0]["severity_reason"]) > 200  # no maxLength: it keeps going
    assert whole.eval_count == -(-len(whole.content) // 4)
    cut = chatty(_chatty_body(capped, 40))
    assert (cut.done_reason, cut.eval_count, len(cut.content)) == ("length", 40, 160)
    assert whole.content.startswith(cut.content)
    review = json.loads(chatty(_chatty_body(REVIEW_FMT, 10_000)).content)
    assert [n["ref"] for n in review["notes"]] == [1, 2] and review["findings"] == []
    with build("chatty") as fake:
        assert fake.responder is chatty
