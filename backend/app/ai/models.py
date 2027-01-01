"""Model choice and the cheap gates that decide whether the local AI can run at all."""

from __future__ import annotations

import asyncio
import os
import re
import time
from collections.abc import Callable, Collection, Mapping
from dataclasses import dataclass
from urllib.parse import urlsplit

import psutil

from app.ai.client import AiCallError, AiTimeouts, OllamaClient
from app.ai.openai_client import OpenAiClient, can_chat
from app.capabilities import _local_model_name
from app.config import LOOPBACK_HOSTS

GIB = 1024**3
MODEL_7B = "qwen2.5-coder:7b"
MODEL_SMALL = "qwen2.5-coder:1.5b"
TIER_THRESHOLD_BYTES = 15 * GIB
RAM_ESTIMATE_BYTES = {MODEL_7B: int(5.5 * GIB), MODEL_SMALL: int(1.6 * GIB)}
RAM_HEADROOM_BYTES = GIB
MIN_OLLAMA_VERSION = (0, 40, 4)
MIN_OLLAMA_VERSION_TEXT = "0.40.4"
QUICK_CHECK_TIMEOUT_S = 3.0

_VERSION_RE = re.compile(r"\d+\.\d+\.\d+")


def choose_tier(total_bytes: int) -> str:
    return MODEL_7B if total_bytes >= TIER_THRESHOLD_BYTES else MODEL_SMALL


def total_ram() -> int:
    return int(psutil.virtual_memory().total)


def available_ram() -> int:
    return int(psutil.virtual_memory().available)


def parse_version(text: str | None) -> tuple[int, int, int] | None:
    match = _VERSION_RE.match(text.strip()) if isinstance(text, str) else None
    if match is None:
        return None
    major, minor, patch = (int(part) for part in match.group().split("."))
    return (major, minor, patch)


def version_ok(text: str | None) -> bool:
    parsed = parse_version(text)
    return parsed is not None and parsed >= MIN_OLLAMA_VERSION


def installed_models(tags: list[dict]) -> dict[str, dict]:
    """Every local model that can write text, mapped to its ``/api/tags`` entry."""
    found: dict[str, dict] = {}
    for entry in tags:
        name = _local_model_name(entry)
        if name and can_chat(name) and not _embeds(entry):
            found[name] = entry
    return found


def _embeds(entry: dict) -> bool:
    details = entry.get("details")
    return isinstance(details, dict) and "bert" in str(details.get("family")).lower()


def _size(entry: object) -> int | None:
    size = entry.get("size") if isinstance(entry, Mapping) else None
    return size if isinstance(size, int) and not isinstance(size, bool) and size > 0 else None


def ram_estimate(model: str, size: int | None) -> int | None:
    """Memory ``model`` needs: measured for VibeScan's own two, else its file plus its context."""
    if model in RAM_ESTIMATE_BYTES:
        return RAM_ESTIMATE_BYTES[model]
    return None if size is None else int(size * 1.1) + GIB // 2


def normalize_server(text: str) -> str:
    """``http://127.0.0.1:1234`` from what a person types or an app shows; ValueError if unusable.

    Only this computer is accepted, so the code being checked never leaves it.
    """
    text = text.strip()
    parts = urlsplit(text if "://" in text else f"http://{text}")
    if parts.scheme not in ("http", "https") or parts.hostname not in LOOPBACK_HOSTS:
        raise ValueError("the address must be on this computer, like http://127.0.0.1:1234")
    if parts.username or parts.password:
        raise ValueError("the address must not contain a user name or password")
    host = f"[{parts.hostname}]" if ":" in parts.hostname else parts.hostname
    if host == "localhost":
        host = "127.0.0.1"  # many of these servers do not answer on ::1
    return f"{parts.scheme}://{host}:{parts.port or (443 if parts.scheme == 'https' else 80)}"


def server_of(values: Mapping[str, object]) -> str | None:
    """The OpenAI-style server picked in the settings; None means Ollama."""
    value = values.get("ai_server")
    try:
        return normalize_server(value) if isinstance(value, str) and value else None
    except ValueError:
        return None


def connect(
    url: str,
    server: str | None,
    *,
    timeouts: AiTimeouts,
    clock: Callable[[], float] = time.monotonic,
) -> OllamaClient:
    kind = OllamaClient if server is None else OpenAiClient
    return kind(server or url, timeouts=timeouts, clock=clock)


def resolve_model(
    stored_tag: str | None, installed: Collection[str], total_bytes: int
) -> str | None:
    if stored_tag is not None and stored_tag in installed:
        return stored_tag
    tier = choose_tier(total_bytes)
    if tier in installed:
        return tier
    other = MODEL_SMALL if tier == MODEL_7B else MODEL_7B
    return other if other in installed else _best_other(installed, total_bytes)


def _best_other(installed: Collection[str], total_bytes: int) -> str | None:
    """Without VibeScan's own models: the biggest that fits, coding models first."""
    sizes = {
        name: _size(installed[name]) if isinstance(installed, Mapping) else None
        for name in installed
    }
    if not sizes:
        return None

    def rank(name: str) -> tuple[bool, bool, int, str]:
        need = ram_estimate(name, sizes[name])
        fits = need is None or need + 2 * GIB <= total_bytes
        size = sizes[name] or 0
        return (not fits, "code" not in name.lower(), -size if fits else size, name)

    return min(sizes, key=rank)


def is_remote(show: dict) -> bool:
    details = show.get("details")
    layers = [show, details] if isinstance(details, dict) else [show]
    return any(layer.get(key) for layer in layers for key in ("remote_host", "remote_model"))


def _show_problem(show: dict) -> str | None:
    """Why the model behind this ``/api/show`` reply cannot be used, if so."""
    if is_remote(show):
        return "model_not_allowed"
    abilities = show.get("capabilities")
    can_write = not isinstance(abilities, list) or "completion" in abilities
    return None if can_write else "model_not_chat"


def physical_cores() -> int:
    return psutil.cpu_count(logical=False) or os.cpu_count() or 1


def num_thread(cores: int | None = None) -> int:
    return max(1, (physical_cores() if cores is None else cores) - 1)


def ram_ok(model: str, *, loaded: Collection[str], available: int, size: int | None = None) -> bool:
    need = ram_estimate(model, size)
    return model in loaded or need is None or available >= need + RAM_HEADROOM_BYTES


@dataclass(frozen=True)
class Readiness:
    ready: bool
    reason: str | None
    reachable: bool
    version: str | None
    version_ok: bool
    model: str | None
    digest: str | None
    installed: dict[str, dict]
    server: str | None = None

    def fits_ram(self, loaded: Collection[str], *, force_cpu: bool) -> bool:
        """Whether there is memory to load the model now."""
        if self.model is None or self.server is not None:
            return True  # another app loads its own model
        if not force_cpu and self.model not in RAM_ESTIMATE_BYTES:
            return True  # it may sit on the graphics card; Ollama knows, VibeScan does not
        size = _size(self.installed.get(self.model))
        return ram_ok(self.model, loaded=loaded, available=available_ram(), size=size)


def _not_ready(
    reason: str,
    *,
    reachable: bool = True,
    version: str | None = None,
    ok: bool = False,
    model: str | None = None,
    installed: dict[str, dict] | None = None,
) -> Readiness:
    return Readiness(False, reason, reachable, version, ok, model, None, installed or {})


def _show_reason(exc: AiCallError) -> str:
    if exc.outcome == "connect_error":
        return "ollama_unreachable"
    return "model_missing" if exc.outcome == "http_error" else "model_not_allowed"


async def check_ready(
    client: OllamaClient, stored_tag: str | None, *, total_bytes: int | None = None
) -> Readiness:
    """Reachable, new enough, model installed and local. No RAM check (the job does that)."""
    total = total_ram() if total_bytes is None else total_bytes
    if isinstance(client, OpenAiClient):
        return await _check_server(client, stored_tag)
    version = await client.version()
    if version is None:
        return _not_ready("ollama_unreachable", reachable=False)
    ok = version_ok(version)
    if not ok:
        return _not_ready("ollama_outdated", version=version)
    try:
        installed = installed_models(await client.tags())
    except AiCallError as exc:
        return _not_ready(_show_reason(exc), version=version, ok=True)
    model = resolve_model(stored_tag, installed, total)
    if model is None:
        return _not_ready("model_missing", version=version, ok=True, installed=installed)
    try:
        show = await client.show(model)
    except AiCallError as exc:
        return _not_ready(
            _show_reason(exc), version=version, ok=True, model=model, installed=installed
        )
    if problem := _show_problem(show):
        return _not_ready(problem, version=version, ok=True, model=model, installed=installed)
    digest = installed[model].get("digest")
    return Readiness(
        True,
        None,
        True,
        version,
        True,
        model,
        digest if isinstance(digest, str) else None,
        installed,
    )


async def _check_server(client: OpenAiClient, stored_tag: str | None) -> Readiness:
    """The picked app answers and has the picked model."""
    server = client.base_url
    try:
        installed = installed_models(await client.tags())
    except AiCallError as exc:
        reason = "server_needs_key" if exc.outcome == "needs_key" else "server_unreachable"
        return Readiness(False, reason, False, None, False, None, None, {}, server)
    if stored_tag in installed:
        model = stored_tag
    elif installed and (stored_tag is None or len(installed) == 1):
        model = next(iter(installed))  # apps that hold one model rename it when it changes
    else:
        return Readiness(False, "server_no_model", True, None, True, None, None, installed, server)
    # There is no checksum to ask for, so earlier answers are reused by model name.
    return Readiness(True, None, True, None, True, model, f"name:{model}", installed, server)


def _quick_timeouts() -> AiTimeouts:
    return AiTimeouts(connect=3, read=3, write=3, pool=3, total=3)


async def quick_check(url: str, stored_tag: str | None, server: str | None = None) -> Readiness:
    client = connect(url, server, timeouts=_quick_timeouts())
    try:
        async with asyncio.timeout(QUICK_CHECK_TIMEOUT_S):
            return await check_ready(client, stored_tag)
    except TimeoutError:
        if server is not None:
            return Readiness(
                False, "server_unreachable", False, None, False, None, None, {}, server
            )
        return _not_ready("ollama_unreachable", reachable=False)
    finally:
        await client.aclose()


def ready_fields(ready: Readiness) -> dict:
    """Health-endpoint AI fields."""
    return {
        "models": list(ready.installed),
        "version_ok": ready.version_ok,
        "ai_ready": ready.ready,
        "ai_reason": ready.reason,
    }


def probe_model(stored_tag: str | None, probe: Mapping[str, object]) -> str | None:
    """The model VibeScan would use, from the health endpoint's Ollama probe."""
    raw, sizes = probe.get("models"), probe.get("sizes")
    sizes = sizes if isinstance(sizes, Mapping) else {}
    names = [m for m in raw if isinstance(m, str) and can_chat(m)] if isinstance(raw, list) else []
    return resolve_model(stored_tag, {n: {"size": sizes.get(n)} for n in names}, total_ram())


async def health_fields(url: str, stored_tag: str | None, probe: Mapping[str, object]) -> dict:
    """Health-endpoint AI fields from the existing Ollama probe plus at most one ``/api/show``."""
    raw = probe.get("models")
    names = [m for m in raw if isinstance(m, str) and can_chat(m)] if isinstance(raw, list) else []
    version = probe.get("version")
    version = version if isinstance(version, str) else None
    ok = version_ok(version)

    def fields(reason: str | None) -> dict:
        return {"models": names, "version_ok": ok, "ai_ready": reason is None, "ai_reason": reason}

    if not probe.get("reachable"):
        return fields("ollama_unreachable")
    if not ok:
        return fields("ollama_outdated")
    model = probe_model(stored_tag, probe)
    if model is None:
        return fields("model_missing")
    client = OllamaClient(url, timeouts=_quick_timeouts())
    try:
        async with asyncio.timeout(QUICK_CHECK_TIMEOUT_S):
            show = await client.show(model)
    except AiCallError as exc:
        return fields(_show_reason(exc))
    except TimeoutError:
        return fields("ollama_unreachable")
    finally:
        await client.aclose()
    return fields(_show_problem(show))
