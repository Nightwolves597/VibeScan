"""Streaming client for the local Ollama server (loopback only, six endpoints, no auth)."""

from __future__ import annotations

import asyncio
import json
import time
import weakref
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

import httpx

from app.config import LOOPBACK_HOSTS
from app.jobs.cancel import CancelToken

AI_ENDPOINTS: frozenset[tuple[str, str]] = frozenset(
    {
        ("GET", "/api/version"),
        ("GET", "/api/tags"),
        ("GET", "/api/ps"),
        ("POST", "/api/show"),
        ("POST", "/api/chat"),
        ("POST", "/api/generate"),
    }
)
MAX_CONTENT_BYTES = 65_536
CANCEL_POLL_S = 0.5
KEEP_ALIVE = "30m"


@dataclass(frozen=True)
class AiTimeouts:
    connect: float = 5.0
    read: float = 120.0
    write: float = 30.0
    pool: float = 5.0
    total: float = 240.0
    warmup: float = 300.0


@dataclass(frozen=True)
class ChatResult:
    content: str
    done_reason: str | None
    prompt_eval_count: int | None
    eval_count: int | None
    prompt_eval_duration: int | None
    eval_duration: int | None
    total_duration: int | None
    raw_bytes: int
    duration_s: float


class AiCallError(Exception):
    """A generation or probe call failed; ``outcome`` is one of the ``ai_calls.outcome`` values."""

    def __init__(self, outcome: str, message: str) -> None:
        super().__init__(message)
        self.outcome = outcome


class AiCancelled(Exception):
    """The cancel token was set while a call was in flight."""


_SEMAPHORES: weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, asyncio.Semaphore] = (
    weakref.WeakKeyDictionary()
)


def generation_semaphore() -> asyncio.Semaphore:
    """The one-at-a-time gate for generation calls (one per running event loop)."""
    loop = asyncio.get_running_loop()
    sem = _SEMAPHORES.get(loop)
    if sem is None:
        sem = _SEMAPHORES[loop] = asyncio.Semaphore(1)
    return sem


def build_chat_body(
    model: str,
    system: str,
    user: str,
    *,
    fmt: dict,
    num_predict: int,
    num_thread: int,
    force_cpu: bool,
) -> dict:
    options: dict[str, Any] = {
        "temperature": 0,
        "seed": 42,
        "num_ctx": 8192,
        "num_predict": num_predict,
        "num_thread": num_thread,
    }
    if force_cpu:
        options["num_gpu"] = 0
    return {
        "model": model,
        "stream": True,
        "keep_alive": KEEP_ALIVE,
        "format": fmt,
        "messages": [
            {"role": "system", "content": system},
            {"role": "user", "content": user},
        ],
        "options": options,
    }


def _opt_int(value: object) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


class OllamaClient:
    def __init__(
        self,
        base_url: str,
        *,
        timeouts: AiTimeouts = AiTimeouts(),  # noqa: B008 - frozen dataclass
        clock: Callable[[], float] = time.monotonic,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        parts = urlsplit(base_url)
        if parts.scheme not in ("http", "https") or parts.hostname not in LOOPBACK_HOSTS:
            raise ValueError("The AI server must be on this machine")
        self._timeouts = timeouts
        self._clock = clock
        self.thinks = False  # the model reasons before it answers (learned from the server)
        self._http = httpx.AsyncClient(
            base_url=base_url,
            trust_env=False,
            follow_redirects=False,
            timeout=httpx.Timeout(
                connect=timeouts.connect,
                read=timeouts.read,
                write=timeouts.write,
                pool=timeouts.pool,
            ),
            transport=transport,
        )

    @property
    def base_url(self) -> str:
        return str(self._http.base_url).rstrip("/")

    async def aclose(self) -> None:
        await self._http.aclose()

    # -- small JSON endpoints

    async def _json(self, method: str, path: str, body: dict | None = None) -> Any:
        try:
            if method == "GET":
                resp = await self._http.get(path)
            else:
                resp = await self._http.post(path, json=body)
        except httpx.HTTPError as exc:
            raise AiCallError("connect_error", f"{path}: {type(exc).__name__}") from exc
        if resp.status_code >= 400:
            raise AiCallError("http_error", f"{path}: HTTP {resp.status_code}")
        try:
            return resp.json()
        except ValueError as exc:
            raise AiCallError("invalid_json", f"{path}: reply is not JSON") from exc

    async def version(self) -> str | None:
        try:
            doc = await self._json("GET", "/api/version")
        except AiCallError:
            return None
        version = doc.get("version") if isinstance(doc, dict) else None
        return version if isinstance(version, str) else None

    async def _models(self, path: str) -> list[dict]:
        doc = await self._json("GET", path)
        models = doc.get("models") if isinstance(doc, dict) else None
        if not isinstance(models, list):
            raise AiCallError("invalid_json", f"{path}: no model list")
        return [m for m in models if isinstance(m, dict)]

    async def tags(self) -> list[dict]:
        return await self._models("/api/tags")

    async def ps(self) -> list[dict]:
        return await self._models("/api/ps")

    async def show(self, model: str) -> dict:
        doc = await self._json("POST", "/api/show", {"model": model})
        if not isinstance(doc, dict):
            raise AiCallError("invalid_json", "/api/show: reply is not an object")
        abilities = doc.get("capabilities")
        self.thinks = isinstance(abilities, list) and "thinking" in abilities
        return doc

    async def unload(self, model: str) -> bool:
        try:
            resp = await self._http.post("/api/generate", json={"model": model, "keep_alive": 0})
        except Exception:
            return False
        return resp.status_code < 400

    # -- generation

    async def chat(
        self,
        body: dict,
        *,
        cancel: CancelToken,
        warmup: bool = False,
        total_s: float | None = None,
    ) -> ChatResult:
        t = self._timeouts
        cap = t.warmup if warmup else t.total
        limit = cap if total_s is None else min(cap, total_s)
        async with generation_semaphore():
            work = asyncio.ensure_future(self._stream(body, cancel, warmup))
            watcher = asyncio.ensure_future(self._watch(cancel))
            try:
                async with asyncio.timeout(limit):
                    await asyncio.wait({work, watcher}, return_when=asyncio.FIRST_COMPLETED)
                if not work.done():  # the watcher fired first
                    await self._stop(work)
                    raise AiCancelled()
                return work.result()
            except TimeoutError as exc:
                await self._stop(work)
                raise AiCallError("timeout", f"no complete reply within {limit:g}s") from exc
            finally:
                watcher.cancel()
                if not work.done():
                    await self._stop(work)

    @staticmethod
    async def _stop(work: asyncio.Future) -> None:
        work.cancel()
        try:
            await work
        except BaseException:
            pass

    @staticmethod
    async def _watch(cancel: CancelToken) -> None:
        while not cancel.is_set():
            await asyncio.sleep(CANCEL_POLL_S)

    async def pull(
        self, model: str, on_progress: Callable[[str, int | None, int | None], None]
    ) -> None:
        """Download [model] into Ollama, reporting (status, completed, total) as it streams."""
        timeout = httpx.Timeout(connect=self._timeouts.connect, read=600.0, write=30.0, pool=30.0)
        try:
            async with self._http.stream(
                "POST", "/api/pull", json={"model": model, "stream": True}, timeout=timeout
            ) as resp:
                if resp.status_code >= 400:
                    raise AiCallError("http_error", f"/api/pull: HTTP {resp.status_code}")
                async for line in resp.aiter_lines():
                    if not line.strip():
                        continue
                    try:
                        doc = json.loads(line)
                    except ValueError as exc:
                        raise AiCallError("invalid_json", "a pull line is not JSON") from exc
                    if not isinstance(doc, dict):
                        continue
                    if "error" in doc:
                        raise AiCallError("http_error", str(doc["error"])[:200])
                    status = doc.get("status")
                    on_progress(
                        status if isinstance(status, str) else "",
                        _opt_int(doc.get("completed")),
                        _opt_int(doc.get("total")),
                    )
                    if status == "success":
                        return
        except httpx.TimeoutException as exc:
            raise AiCallError("timeout", f"/api/pull: {type(exc).__name__}") from exc
        except httpx.HTTPError as exc:
            raise AiCallError("connect_error", f"/api/pull: {type(exc).__name__}") from exc
        raise AiCallError("connect_error", "the download ended before it finished")

    async def _stream(self, body: dict, cancel: CancelToken, warmup: bool) -> ChatResult:
        t = self._timeouts
        started = self._clock()
        kwargs: dict[str, Any] = {}
        if warmup:
            kwargs["timeout"] = httpx.Timeout(
                connect=t.connect, read=t.warmup, write=t.write, pool=t.pool
            )
        if self.thinks:
            # The answer is short and has a fixed shape; thinking would use up its token limit.
            body = {**body, "think": False}
        parts: list[str] = []
        size = 0
        final: dict | None = None
        try:
            async with self._http.stream("POST", "/api/chat", json=body, **kwargs) as resp:
                if resp.status_code >= 400:
                    raise AiCallError("http_error", f"/api/chat: HTTP {resp.status_code}")
                async for line in resp.aiter_lines():
                    if cancel.is_set():
                        await resp.aclose()
                        raise AiCancelled()
                    if not line.strip():
                        continue
                    try:
                        doc = json.loads(line)
                    except ValueError as exc:
                        raise AiCallError("invalid_json", "a reply line is not JSON") from exc
                    if not isinstance(doc, dict):
                        raise AiCallError("invalid_json", "a reply line is not an object")
                    if "error" in doc:
                        raise AiCallError("http_error", "Ollama reported an error")
                    message = doc.get("message")
                    message = message if isinstance(message, dict) else {}
                    if message.get("tool_calls"):
                        raise AiCallError("tool_calls", "the model asked to call a tool")
                    piece = message.get("content")
                    if isinstance(piece, str) and piece:
                        parts.append(piece)
                        size += len(piece.encode("utf-8"))
                        if size > MAX_CONTENT_BYTES:
                            raise AiCallError("length", "the reply is over 64 KiB")
                    if doc.get("done"):
                        final = doc
                        break
        except httpx.TimeoutException as exc:
            raise AiCallError("timeout", f"/api/chat: {type(exc).__name__}") from exc
        except httpx.HTTPError as exc:
            raise AiCallError("connect_error", f"/api/chat: {type(exc).__name__}") from exc
        if final is None:
            raise AiCallError("connect_error", "the reply ended before it was complete")
        reason = final.get("done_reason")
        return ChatResult(
            content="".join(parts),
            done_reason=reason if isinstance(reason, str) else None,
            prompt_eval_count=_opt_int(final.get("prompt_eval_count")),
            eval_count=_opt_int(final.get("eval_count")),
            prompt_eval_duration=_opt_int(final.get("prompt_eval_duration")),
            eval_duration=_opt_int(final.get("eval_duration")),
            total_duration=_opt_int(final.get("total_duration")),
            raw_bytes=size,
            duration_s=self._clock() - started,
        )
