"""Model choice and the cheap gates that decide whether the local AI can run at all."""

from __future__ import annotations

import asyncio
import os
import re
from collections.abc import Collection, Mapping
from dataclasses import dataclass

import psutil

from app.ai.client import AiCallError, AiTimeouts, OllamaClient
from app.capabilities import ALLOWED_MODELS, _local_model_name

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
    """Allow-listed local tags mapped to their ``/api/tags`` entry."""
    found: dict[str, dict] = {}
    for entry in tags:
        name = _local_model_name(entry)
        if name in ALLOWED_MODELS:
            found[name] = entry
    return found


def resolve_model(
    stored_tag: str | None, installed: Collection[str], total_bytes: int
) -> str | None:
    if stored_tag in ALLOWED_MODELS and stored_tag in installed:
        return stored_tag
    tier = choose_tier(total_bytes)
    if tier in installed:
        return tier
    other = MODEL_SMALL if tier == MODEL_7B else MODEL_7B
    return other if other in installed else None


def is_remote(show: dict) -> bool:
    details = show.get("details")
    layers = [show, details] if isinstance(details, dict) else [show]
    return any(layer.get(key) for layer in layers for key in ("remote_host", "remote_model"))


def physical_cores() -> int:
    return psutil.cpu_count(logical=False) or os.cpu_count() or 1


def num_thread(cores: int | None = None) -> int:
    return max(1, (physical_cores() if cores is None else cores) - 1)


def ram_ok(model: str, *, loaded: Collection[str], available: int) -> bool:
    if model in loaded:
        return True
    return available >= RAM_ESTIMATE_BYTES[model] + RAM_HEADROOM_BYTES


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
    if is_remote(show):
        return _not_ready(
            "model_not_allowed", version=version, ok=True, model=model, installed=installed
        )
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


def _quick_timeouts() -> AiTimeouts:
    return AiTimeouts(connect=3, read=3, write=3, pool=3, total=3)


async def quick_check(url: str, stored_tag: str | None) -> Readiness:
    client = OllamaClient(url, timeouts=_quick_timeouts())
    try:
        async with asyncio.timeout(QUICK_CHECK_TIMEOUT_S):
            return await check_ready(client, stored_tag)
    except TimeoutError:
        return _not_ready("ollama_unreachable", reachable=False)
    finally:
        await client.aclose()


async def health_fields(url: str, stored_tag: str | None, probe: Mapping[str, object]) -> dict:
    """Health-endpoint AI fields from the existing Ollama probe plus at most one ``/api/show``."""
    raw = probe.get("models")
    # Contract: the installed allow-listed tags only (other local models are not VibeScan's).
    names = (
        [m for m in raw if isinstance(m, str) and m in ALLOWED_MODELS]
        if isinstance(raw, list)
        else []
    )
    version = probe.get("version")
    version = version if isinstance(version, str) else None
    ok = version_ok(version)

    def fields(reason: str | None) -> dict:
        return {"models": names, "version_ok": ok, "ai_ready": reason is None, "ai_reason": reason}

    if not probe.get("reachable"):
        return fields("ollama_unreachable")
    if not ok:
        return fields("ollama_outdated")
    model = resolve_model(stored_tag, names, total_ram())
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
    return fields("model_not_allowed" if is_remote(show) else None)
