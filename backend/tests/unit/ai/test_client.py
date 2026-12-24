import asyncio
import time

import pytest

from app.ai.client import (
    AI_ENDPOINTS,
    AiCallError,
    AiCancelled,
    AiTimeouts,
    OllamaClient,
    build_chat_body,
)
from app.jobs.cancel import CancelToken
from tests.fakes.ollama import (
    Drop,
    ErrorLine,
    FakeOllamaServer,
    Garbage,
    Hang,
    HttpError,
    Stall,
    Stream,
    ToolCalls,
    Trickle,
)
from tests.script_helpers import closed_port

FAST = AiTimeouts(connect=0.2, read=0.5, write=0.5, pool=0.5, total=1.5, warmup=2.0)
BODY = build_chat_body(
    "qwen2.5-coder:1.5b",
    "sys",
    "user",
    fmt={"type": "object"},
    num_predict=100,
    num_thread=3,
    force_cpu=True,
)


def test_chat_body_has_exactly_the_contract_options():
    assert BODY == {
        "model": "qwen2.5-coder:1.5b",
        "stream": True,
        "keep_alive": "30m",
        "format": {"type": "object"},
        "messages": [{"role": "system", "content": "sys"}, {"role": "user", "content": "user"}],
        "options": {
            "temperature": 0,
            "seed": 42,
            "num_ctx": 8192,
            "num_predict": 100,
            "num_thread": 3,
            "num_gpu": 0,
        },
    }
    gpu = build_chat_body("m", "s", "u", fmt={}, num_predict=1, num_thread=1, force_cpu=False)
    assert "num_gpu" not in gpu["options"] and "think" not in gpu and "tools" not in gpu


async def test_chunks_join_and_stats_come_back():
    with FakeOllamaServer() as fake:
        fake.push(
            Stream(
                '{"notes": [], "findings": []}',
                chunks=5,
                eval_count=50,
                eval_duration=5_000_000_000,
            )
        )
        client = OllamaClient(fake.url, timeouts=FAST)
        res = await client.chat(BODY, cancel=CancelToken())
        await client.aclose()
    assert res.content == '{"notes": [], "findings": []}' and res.done_reason == "stop"
    assert (res.eval_count, res.eval_duration) == (50, 5_000_000_000)


@pytest.mark.parametrize(
    ("script", "outcome"),
    [
        (Stall(5), "timeout"),
        (Trickle(0.1), "timeout"),
        (Hang(), "timeout"),
        (HttpError(500), "http_error"),
        (ErrorLine("boom"), "http_error"),
        (ToolCalls(), "tool_calls"),
        (Garbage(), "invalid_json"),
        (Drop(after_chunks=1), "connect_error"),
        (Stream("x" * 70_000, chunks=10), "length"),
    ],
)
async def test_failures_map_to_outcomes(script, outcome):
    with FakeOllamaServer() as fake:
        fake.push(script)
        client = OllamaClient(fake.url, timeouts=FAST)
        with pytest.raises(AiCallError) as err:
            await client.chat(BODY, cancel=CancelToken())
        await client.aclose()
    assert err.value.outcome == outcome


async def test_length_done_reason_is_returned_not_raised():
    with FakeOllamaServer() as fake:
        fake.push(Stream("{}", done_reason="length"))
        res = await OllamaClient(fake.url, timeouts=FAST).chat(BODY, cancel=CancelToken())
    assert res.done_reason == "length"


async def test_cancel_closes_the_stream_within_a_second():
    token = CancelToken()
    with FakeOllamaServer() as fake:
        fake.push(Stall(10))
        client = OllamaClient(fake.url, timeouts=AiTimeouts(read=30, total=60))
        asyncio.get_running_loop().call_later(0.2, token.set, "user")
        t = time.monotonic()
        with pytest.raises(AiCancelled):
            await client.chat(BODY, cancel=token)
        assert time.monotonic() - t < 1.2


async def test_total_s_shortens_the_call_for_the_hard_stop():
    with FakeOllamaServer() as fake:
        fake.push(Trickle(0.05))
        client = OllamaClient(fake.url, timeouts=AiTimeouts(read=30, total=60))
        t = time.monotonic()
        with pytest.raises(AiCallError) as err:
            await client.chat(BODY, cancel=CancelToken(), total_s=0.3)
    assert err.value.outcome == "timeout" and time.monotonic() - t < 1.0


async def test_generation_calls_never_overlap():
    with FakeOllamaServer() as fake:
        fake.push(Stream("{}", chunks=4, delay_s=0.05), Stream("{}", chunks=4, delay_s=0.05))
        a, b = OllamaClient(fake.url, timeouts=FAST), OllamaClient(fake.url, timeouts=FAST)
        await asyncio.gather(a.chat(BODY, cancel=CancelToken()), b.chat(BODY, cancel=CancelToken()))
    assert fake.peak_chat_streams == 1


@pytest.mark.parametrize(
    "url", ["http://10.0.0.5:11434", "http://ollama.example:11434", "file:///tmp/x"]
)
def test_non_loopback_url_is_refused(url):
    with pytest.raises(ValueError):
        OllamaClient(url)


async def test_only_the_six_endpoints_no_auth_no_proxy(monkeypatch):
    for var in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"):
        monkeypatch.setenv(var, f"http://127.0.0.1:{closed_port()}")
    with FakeOllamaServer() as fake:
        c = OllamaClient(fake.url, timeouts=FAST)
        assert await c.version() == "0.40.5"
        await c.tags(), await c.ps(), await c.show("qwen2.5-coder:1.5b")
        await c.chat(BODY, cancel=CancelToken())
        assert await c.unload("qwen2.5-coder:1.5b") is True
    assert set(fake.paths()) == AI_ENDPOINTS
    assert fake.seen[-1].body == {"model": "qwen2.5-coder:1.5b", "keep_alive": 0}


async def test_unload_and_version_never_raise():
    c = OllamaClient(f"http://127.0.0.1:{closed_port()}", timeouts=FAST)
    assert await c.version() is None and await c.unload("qwen2.5-coder:1.5b") is False
