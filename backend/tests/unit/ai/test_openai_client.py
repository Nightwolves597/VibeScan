"""Any local AI app: one client that copes with what each of them refuses or adds."""

import json

import pytest

from app.ai import models
from app.ai.client import AiCallError, AiTimeouts, build_chat_body
from app.ai.openai_client import FULL, MINIMAL, PLAIN, SCHEMA, OpenAiClient, can_chat, openai_body
from app.ai.replies import coerce, extract_json
from app.ai.schemas import parse_triage, triage_grammar
from app.jobs.cancel import CancelToken
from tests.fakes.openai import FakeOpenAi
from tests.script_helpers import closed_port

FAST = AiTimeouts(connect=0.5, read=2, write=2, pool=2, total=4, warmup=4)
ITEM = {
    "ref": 1,
    "verdict": "likely_real",
    "confidence": "high",
    "reason": "Input reaches the query.",
    "evidence_line": 3,
    "severity_change": "keep",
    "severity_reason": "",
}
BODY = build_chat_body(
    "any-model",
    "sys",
    "TASK: triage",
    fmt=triage_grammar(1),
    num_predict=300,
    num_thread=3,
    force_cpu=True,
)


async def _chat(fake, times=1):
    client = OpenAiClient(fake.url, timeouts=FAST)
    fake.reply = lambda body: json.dumps({"items": [ITEM]})
    try:
        for _ in range(times):
            result = await client.chat(BODY, cancel=CancelToken())
        return client, result
    finally:
        await client.aclose()


@pytest.mark.parametrize(
    ("style", "step", "first_calls"),
    [("lmstudio", FULL, 1), ("no_schema", PLAIN, 3), ("gpt4all", MINIMAL, 4)],
)
async def test_every_kind_of_app_gives_a_usable_answer(style, step, first_calls):
    with FakeOpenAi(style) as fake:
        client, result = await _chat(fake)
        assert len(fake.chats) == first_calls
        assert client.step == step
        assert parse_triage(result.content, refs=[1]).items[0].verdict == "likely_real"
        assert result.done_reason == "stop"
        assert result.prompt_eval_duration and result.eval_duration and result.eval_count


async def test_the_step_that_worked_is_remembered():
    with FakeOpenAi("gpt4all") as fake:
        await _chat(fake, times=3)
    assert len(fake.chats) == 4 + 2


def test_request_steps():
    full = openai_body(BODY, FULL)
    assert full["response_format"]["json_schema"]["schema"] == BODY["format"]
    assert full["max_tokens"] == 300 and full["stream"] is True
    assert "chat_template_kwargs" not in openai_body(BODY, SCHEMA)
    plain = openai_body(BODY, PLAIN)
    assert "response_format" not in plain and [m["role"] for m in plain["messages"]] == ["user"]
    assert "JSON schema" in plain["messages"][0]["content"]
    assert set(openai_body(BODY, MINIMAL)) == {"model", "messages", "max_tokens", "temperature"}


async def test_thinking_models_get_room_to_think():
    with FakeOpenAi("no_schema") as fake:
        client, _ = await _chat(fake, times=2)
    assert client.thinks
    assert fake.chats[-1]["max_tokens"] > fake.chats[-2]["max_tokens"]


async def test_a_cut_answer_stays_cut():
    with FakeOpenAi() as fake:
        fake.finish = "length"
        _, result = await _chat(fake)
    assert result.done_reason == "length"


@pytest.mark.parametrize(
    ("error", "outcome", "calls"),
    [
        ((400, "prompt is greater than the context length"), "context_too_small", 1),
        ((400, "nope"), "http_error", 4),
        ((401, "key"), "needs_key", 1),
        ((503, "loading"), "http_error", 1),
    ],
)
async def test_errors_have_a_reason(error, outcome, calls):
    with FakeOpenAi() as fake:
        fake.error = error
        with pytest.raises(AiCallError) as caught:
            await _chat(fake)
    assert (caught.value.outcome, len(fake.chats)) == (outcome, calls)


@pytest.mark.parametrize(
    "text",
    [
        '{"a": 1}',
        'Sure!\n```json\n{"a": 1}\n```\nHope it helps {really}.',
        '<think>{"a": 2}</think>{"a": 1}',
        'still thinking {"a": 2}</think>\n{"a": 1}',
        'use {braces} like {"a": 1}',
    ],
)
def test_extract_json(text):
    assert extract_json(text) == {"a": 1}


def test_extract_json_gives_up():
    assert extract_json("no answer") is None
    assert extract_json('<think>{"a": 1}</think>') is None
    assert extract_json("{" * 5000) is None


def test_coerce_tidies_but_does_not_invent():
    sloppy = {
        "items": {
            **ITEM,
            "ref": "REF 1",
            "verdict": "Likely real",
            "severity_change": None,
            "severity_reason": None,
            "note": "extra",
        }
    }
    fixed = coerce(sloppy, triage_grammar(1))
    assert fixed == {"items": [ITEM]}
    wrong = coerce({"items": [{**ITEM, "verdict": "banana"}]}, triage_grammar(1))
    assert wrong["items"][0]["verdict"] == "banana"  # validation still refuses it


def test_models_that_cannot_write_are_left_out():
    assert all(map(can_chat, ["qwen3-8b", "dolphin-mistral-uncensored", "llama3.1:8b", "phi-4"]))
    for name in ("nomic-embed-text", "bge-m3", "whisper-large-v3", "stable-diffusion-xl"):
        assert not can_chat(name)


@pytest.mark.parametrize(
    ("typed", "address"),
    [
        ("127.0.0.1:1234", "http://127.0.0.1:1234"),
        ("http://localhost:1337/v1", "http://127.0.0.1:1337"),
        (" http://[::1]:8080/ ", "http://[::1]:8080"),
    ],
)
def test_server_address(typed, address):
    assert models.normalize_server(typed) == address


@pytest.mark.parametrize(
    "typed",
    [
        "http://192.168.1.5:1234",
        "https://api.openai.com/v1",
        "ftp://127.0.0.1",
        "",
        "http://a@127.0.0.1",
        "http://127.0.0.1:99999",
        "http://127.0.0.1.evil.com:1",
    ],
)
def test_code_never_leaves_this_pc(typed):
    with pytest.raises(ValueError):
        models.normalize_server(typed)


async def test_readiness_of_another_app():
    with FakeOpenAi(models=("text-embedding-x", "one", "two")) as fake:
        ready = await models.quick_check("", "two", fake.url)
        assert (ready.ready, ready.model, ready.server) == (True, "two", fake.url)
        assert list(ready.installed) == ["one", "two"]
        assert ready.fits_ram([], force_cpu=True)
        gone = await models.quick_check("", "three", fake.url)
        assert (gone.ready, gone.reason) == (False, "server_no_model")
        fake.models = ["renamed"]  # an app that holds one model at a time
        assert (await models.quick_check("", "three", fake.url)).model == "renamed"
        fake.style = "needs_key"
        assert (await models.quick_check("", "two", fake.url)).reason == "server_needs_key"
    down = await models.quick_check("", "two", f"http://127.0.0.1:{closed_port()}")
    assert (down.reachable, down.reason) == (False, "server_unreachable")
