"""Client for any local AI server that speaks OpenAI's chat format (loopback only).

LM Studio, Jan, GPT4All, KoboldCpp, llama.cpp, LocalAI, vLLM and many more offer
``/v1/models`` and ``/v1/chat/completions``, but each accepts a different set of options. A call
starts with everything VibeScan would like (streaming, an answer forced into the JSON schema) and,
when the server refuses, steps down to a plainer request; the step that worked is remembered.
"""

from __future__ import annotations

import json
import re
from typing import Any

import httpx

from app.ai.client import (
    MAX_CONTENT_BYTES,
    AiCallError,
    AiCancelled,
    ChatResult,
    OllamaClient,
    _opt_int,
)
from app.ai.replies import coerce, extract_json
from app.jobs.cancel import CancelToken

OPENAI_ENDPOINTS = frozenset({("GET", "/v1/models"), ("POST", "/v1/chat/completions")})
CHARS_PER_TOKEN = 3.2
THINKING_TOKENS = 1500  # extra room for models that reason before they answer
REFUSED = (400, 404, 415, 422, 500, 501)  # "I don't know this option", as servers phrase it
_CONTEXT = re.compile(r"context|n_ctx|too (long|many tokens)|maximum.{0,20}length", re.IGNORECASE)
# Models in a server's list that cannot write an answer.
_NOT_CHAT = re.compile(
    r"embed|rerank|whisper|\bbge\b|\bclip\b|\btts\b|stable-?diffusion|\bsdxl?\b", re.IGNORECASE
)

# The steps, from everything to the bare minimum (GPT4All takes only the last one).
FULL, SCHEMA, PLAIN, MINIMAL = range(4)


def can_chat(name: str) -> bool:
    return _NOT_CHAT.search(name) is None


def openai_body(body: dict, step: int, *, extra_tokens: int = 0) -> dict:
    """An Ollama chat body as a ``/v1/chat/completions`` body for one of the steps."""
    system, user = (m["content"] for m in body["messages"])
    options, schema = body["options"], body["format"]
    out: dict[str, Any] = {
        "model": body["model"],
        "temperature": options["temperature"],
        "max_tokens": options["num_predict"] + extra_tokens,
    }
    if step < MINIMAL:
        out |= {"stream": True, "stream_options": {"include_usage": True}}
    if step <= SCHEMA:
        out["seed"] = options["seed"]
        out["response_format"] = {
            "type": "json_schema",
            "json_schema": {"name": "answer", "strict": True, "schema": schema},
        }
        out["messages"] = [
            {"role": "system", "content": system},
            {"role": "user", "content": user},
        ]
        if step == FULL:
            out["chat_template_kwargs"] = {"enable_thinking": False}
        return out
    # Some chat templates have no system role, so everything goes into one message.
    shape = json.dumps(schema, separators=(",", ":"))
    rule = f"Reply with one JSON object and nothing else. It must match this JSON schema:\n{shape}"
    out["messages"] = [{"role": "user", "content": f"{system}\n\n{rule}\n\n{user}"}]
    return out


class _Refused(Exception):
    def __init__(self, status: int, text: str) -> None:
        super().__init__(f"HTTP {status}")
        self.text = text


class _Reply:
    """A reply as it arrives, whole or in pieces."""

    def __init__(self) -> None:
        self.parts: list[str] = []
        self.size = 0
        self.pieces = 0
        self.thought = False
        self.reason: str | None = None
        self.usage: dict = {}
        self.first_at: float | None = None

    def add(self, message: dict, now: float) -> None:
        if message.get("tool_calls"):
            raise AiCallError("tool_calls", "the model asked to call a tool")
        thinking = message.get("reasoning_content") or message.get("reasoning")
        text = message.get("content")
        if thinking or text:
            self.pieces += 1
            self.first_at = now if self.first_at is None else self.first_at
        self.thought = self.thought or bool(thinking)
        if isinstance(text, str) and text:
            self.parts.append(text)
            self.size += len(text.encode("utf-8"))
            if self.size > MAX_CONTENT_BYTES:
                raise AiCallError("length", "the reply is over 64 KiB")


class OpenAiClient(OllamaClient):
    """The same interface as ``OllamaClient``, so the AI passes never need to know."""

    step = FULL

    async def version(self) -> str | None:
        return None

    async def tags(self) -> list[dict]:
        """The server's models that can write text, in the shape of Ollama's list."""
        try:
            resp = await self._http.get("/v1/models")
        except httpx.HTTPError as exc:
            raise AiCallError("connect_error", f"/v1/models: {type(exc).__name__}") from exc
        if resp.status_code in (401, 403):
            raise AiCallError("needs_key", "the server asks for an API key")
        if resp.status_code >= 400:
            raise AiCallError("http_error", f"/v1/models: HTTP {resp.status_code}")
        try:
            rows = resp.json()["data"]
            names = [row["id"] for row in rows if isinstance(row, dict)]
        except (ValueError, KeyError, TypeError) as exc:
            raise AiCallError("invalid_json", "/v1/models: no model list") from exc
        return [{"name": n} for n in names if isinstance(n, str) and n and can_chat(n)]

    async def ps(self) -> list[dict]:
        return []

    async def show(self, model: str) -> dict:
        return {}

    async def unload(self, model: str) -> bool:
        return True  # the other app decides how long its model stays loaded

    async def pull(self, model: str, on_progress: Any) -> None:
        raise AiCallError("http_error", "only Ollama can download models")

    async def _stream(self, body: dict, cancel: CancelToken, warmup: bool) -> ChatResult:
        while True:
            step = self.step
            try:
                return await self._attempt(body, step, cancel, warmup)
            except _Refused as exc:
                if _CONTEXT.search(exc.text):
                    raise AiCallError("context_too_small", "the prompt does not fit") from exc
                if step >= MINIMAL:
                    raise AiCallError("http_error", f"/v1/chat/completions: {exc}") from exc
                self.step = step + 1

    async def _attempt(
        self, body: dict, step: int, cancel: CancelToken, warmup: bool
    ) -> ChatResult:
        t = self._timeouts
        # Without streaming nothing arrives until the whole answer is ready.
        read = t.warmup if warmup else (t.total if step == MINIMAL else t.read)
        timeout = httpx.Timeout(connect=t.connect, read=read, write=t.write, pool=t.pool)
        request = openai_body(body, step, extra_tokens=THINKING_TOKENS if self.thinks else 0)
        reply = _Reply()
        started = self._clock()
        try:
            async with self._http.stream(
                "POST", "/v1/chat/completions", json=request, timeout=timeout
            ) as resp:
                if resp.status_code >= 400:
                    await self._raise_for(resp)
                if "text/event-stream" in resp.headers.get("content-type", ""):
                    await self._read_events(resp, reply, cancel)
                else:
                    await self._read_whole(resp, reply)
        except httpx.TimeoutException as exc:
            raise AiCallError("timeout", f"chat: {type(exc).__name__}") from exc
        except httpx.HTTPError as exc:
            raise AiCallError("connect_error", f"chat: {type(exc).__name__}") from exc
        return self._result(reply, request, body, started)

    @staticmethod
    async def _raise_for(resp: httpx.Response) -> None:
        raw = b""
        async for chunk in resp.aiter_bytes():
            raw += chunk
            if len(raw) > MAX_CONTENT_BYTES:
                break
        if resp.status_code in (401, 403):
            raise AiCallError("needs_key", "the server asks for an API key")
        if resp.status_code in REFUSED:
            raise _Refused(resp.status_code, raw.decode("utf-8", "replace"))
        raise AiCallError("http_error", f"chat: HTTP {resp.status_code}")

    def _take(self, doc: Any, reply: _Reply) -> None:
        if not isinstance(doc, dict):
            raise AiCallError("invalid_json", "a reply part is not an object")
        if doc.get("error"):
            if not reply.pieces:
                raise _Refused(200, json.dumps(doc["error"]))
            raise AiCallError("http_error", "the server reported an error")
        if isinstance(doc.get("usage"), dict):
            reply.usage = doc["usage"]
        choices = doc.get("choices")
        choice = choices[0] if isinstance(choices, list) and choices else None
        if not isinstance(choice, dict):
            return
        message = choice.get("delta") or choice.get("message")
        if isinstance(message, dict):
            reply.add(message, self._clock())
        if isinstance(choice.get("finish_reason"), str):
            reply.reason = choice["finish_reason"]

    async def _read_events(self, resp: httpx.Response, reply: _Reply, cancel: CancelToken) -> None:
        async for line in resp.aiter_lines():
            if cancel.is_set():
                await resp.aclose()
                raise AiCancelled()
            # "error:" is how LM Studio's older versions name their error lines.
            field, _, data = line.partition(":")
            data = data.strip()
            if field not in ("data", "error") or not data:
                continue
            if data == "[DONE]":
                return
            try:
                doc = json.loads(data)
            except ValueError as exc:
                raise AiCallError("invalid_json", "a reply line is not JSON") from exc
            self._take(doc, reply)
        if reply.reason is None:
            raise AiCallError("connect_error", "the reply ended before it was complete")

    async def _read_whole(self, resp: httpx.Response, reply: _Reply) -> None:
        raw = b""
        async for chunk in resp.aiter_bytes():
            raw += chunk
            if len(raw) > 4 * MAX_CONTENT_BYTES:
                raise AiCallError("length", "the reply is too long")
        try:
            doc = json.loads(raw)
        except ValueError as exc:
            raise AiCallError("invalid_json", "the reply is not JSON") from exc
        self._take(doc, reply)
        reply.first_at = None  # it came in one piece, so nothing says when writing began

    def _result(self, reply: _Reply, request: dict, body: dict, started: float) -> ChatResult:
        ended = self._clock()
        content = "".join(reply.parts)
        if reply.thought or "<think>" in content:
            self.thinks = True
        cut = reply.reason in ("length", "max_tokens")
        if not cut and (doc := extract_json(content)) is not None:
            content = json.dumps(coerce(doc, body["format"]), ensure_ascii=False)
        prompt = sum(len(m["content"]) for m in request["messages"])
        prompt_tokens = _opt_int(reply.usage.get("prompt_tokens")) or int(prompt / CHARS_PER_TOKEN)
        tokens = _opt_int(reply.usage.get("completion_tokens")) or max(
            reply.pieces if reply.first_at is not None else 0, int(reply.size / CHARS_PER_TOKEN)
        )
        # The server does not say how long reading and writing took, so split at the first word;
        # a reply in one piece is split the way a typical local model spends its time.
        took = max(ended - started, 1e-6)
        if reply.first_at is not None:
            reading = reply.first_at - started
        else:
            reading = took * prompt_tokens / max(1, prompt_tokens + 10 * tokens)
        return ChatResult(
            content=content,
            done_reason="length" if cut else "stop",
            prompt_eval_count=prompt_tokens or None,
            eval_count=tokens or None,
            prompt_eval_duration=int(reading * 1e9) or None,
            eval_duration=int((took - reading) * 1e9) or None,
            total_duration=int(took * 1e9),
            raw_bytes=reply.size,
            duration_s=ended - started,
        )
