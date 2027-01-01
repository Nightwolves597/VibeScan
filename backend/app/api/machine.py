"""This computer: hardware specs, the AI model that suits it, and downloading that model.

GET  /api/system/specs        hardware, Ollama, installed models and the recommendation
GET  /api/system/local-ai     every local AI app, server and model already on this computer
POST /api/system/ai-server    check an AI server by its address and list its models
POST /api/system/models/pull  start downloading one of VibeScan's models into Ollama
GET  /api/system/models/pull  progress of that download
"""

from __future__ import annotations

import asyncio
import time
from typing import Any
from urllib.parse import urlsplit

from fastapi import APIRouter, Request
from pydantic import BaseModel

from app import localai, sysinfo
from app.ai import models
from app.ai.client import AiCallError, OllamaClient
from app.api.deps import SessionFactoryDep, SettingsDep
from app.capabilities import ALLOWED_MODELS
from app.db.settings_store import read_settings
from app.errors import ApiError

router = APIRouter(tags=["system"])

_specs_cache: tuple[float, sysinfo.Specs] | None = None
SPECS_TTL_S = 30.0


def _specs(settings) -> sysinfo.Specs:
    """Hardware barely changes; cache it so the startup screen and refreshes stay instant."""
    global _specs_cache
    now = time.monotonic()
    if _specs_cache and now - _specs_cache[0] < SPECS_TTL_S:
        cached = _specs_cache[1]
        # RAM in use does change; refresh only that.
        import psutil

        cached.ram_free_gb = round(psutil.virtual_memory().available / sysinfo.GIB, 1)
        return cached
    specs = sysinfo.read_specs(settings.data_dir)
    _specs_cache = (now, specs)
    return specs


async def _nothing() -> None:
    return None


@router.get("/api/system/specs")
async def system_specs(sf: SessionFactoryDep, settings: SettingsDep) -> dict[str, Any]:
    values = await asyncio.to_thread(read_settings, sf)
    stored = values.get("model_tag") if isinstance(values.get("model_tag"), str) else None
    server = models.server_of(values)
    specs, ollama, other = await asyncio.gather(
        asyncio.to_thread(_specs, settings),
        # With another app picked, Ollama is asked only what it has installed.
        models.quick_check(settings.ollama_url, stored if server is None else None),
        models.quick_check(settings.ollama_url, stored, server) if server else _nothing(),
    )
    ready = other or ollama
    installed = sorted(name for name in ollama.installed if name in ALLOWED_MODELS)
    active = ready.model or (
        None if server else models.resolve_model(stored, ollama.installed, models.total_ram())
    )
    force_cpu = values.get("ai_force_cpu") is not False
    rec = sysinfo.recommend(
        specs,
        installed=installed,
        active_model=None if server else active,
        force_cpu=force_cpu,
        ollama_version=ollama.version,
    )
    return {
        "specs": specs.to_json(),
        "ai": {
            "ollama_running": ollama.reachable,
            "ollama_version": ollama.version,
            "ollama_ok": models.version_ok(ollama.version),
            "min_version": models.MIN_OLLAMA_VERSION_TEXT,
            "installed": installed,
            "active_model": active,
            "server": server,
            "server_name": localai.app_name(server) if server else None,
            "force_cpu": force_cpu,
            "ready": ready.ready,
            "reason": ready.reason,
        },
        "recommendation": rec,
        "pull": _pull_state(),
    }


# --- local AI already installed -------------------------------------------------------------------

LOCAL_AI_TTL_S = 60.0
_local_ai_cache: tuple[float, dict[str, Any]] | None = None
_local_ai_lock = asyncio.Lock()


@router.get("/api/system/local-ai")
async def local_ai(
    request: Request, settings: SettingsDep, refresh: bool = False
) -> dict[str, Any]:
    """Search this computer for local AI. Remembered for a minute unless [refresh]."""
    global _local_ai_cache
    asked = time.monotonic()
    async with _local_ai_lock:  # two open tabs share one search
        if _local_ai_cache is not None:
            age = time.monotonic() - _local_ai_cache[0]
            if _local_ai_cache[0] >= asked or (not refresh and age < LOCAL_AI_TTL_S):
                return _local_ai_cache[1]
        # Never knock on our own doors: a honeypot would report VibeScan as an attacker.
        own = {settings.port, (request.scope.get("server") or ("", 0))[1]}
        pots = getattr(request.app.state, "honeypots", None)
        own |= {pot.config["port"] for pot in pots.items.values()} if pots else set()
        result = await localai.scan(
            settings.ollama_url, localai.Places.here(settings.data_dir), own
        )
        _local_ai_cache = (time.monotonic(), result)
        return result


class ServerIn(BaseModel):
    address: str


@router.post("/api/system/ai-server")
async def check_ai_server(body: ServerIn, request: Request) -> dict[str, Any]:
    """The models behind an address the person typed. Saves nothing."""
    try:
        server = models.normalize_server(body.address)
    except ValueError:
        raise ApiError(
            422,
            "bad_address",
            "That address can't be used.",
            "It must be on this PC, for example http://127.0.0.1:1234",
        ) from None
    if urlsplit(server).port == (request.scope.get("server") or ("", 0))[1]:
        raise ApiError(422, "bad_address", "That is VibeScan's own address.", "Try another port.")
    ready = await models.quick_check("", None, server)
    if ready.reason == "server_needs_key":
        raise ApiError(
            409,
            "needs_key",
            "That AI app asks for an API key.",
            "Turn the key off in the app's server settings, then try again.",
        )
    if not ready.reachable:
        raise ApiError(
            409,
            "no_answer",
            f"No AI answered at {server}.",
            "Start the app's local server and load a model, then try again.",
        )
    return {
        "server": server,
        "name": localai.app_name(server),
        "models": [{"name": name} for name in ready.installed],
    }


# --- model download -----------------------------------------------------------------------------


class PullIn(BaseModel):
    model: str


_pull: dict[str, Any] = {
    "model": None,
    "status": "idle",
    "completed": None,
    "total": None,
    "error": None,
}
_pull_task: asyncio.Task | None = None


def _pull_state() -> dict[str, Any]:
    state = dict(_pull)
    done, total = state.get("completed"), state.get("total")
    state["percent"] = round(done * 100 / total, 1) if done and total else None
    return state


async def _run_pull(url: str, model: str) -> None:
    def progress(status: str, completed: int | None, total: int | None) -> None:
        _pull["status"] = "running"
        _pull["step"] = status
        if total:
            _pull["completed"], _pull["total"] = completed or 0, total

    client = OllamaClient(url)
    try:
        await client.pull(model, progress)
        _pull.update(status="done", step="success", error=None)
    except AiCallError as exc:
        _pull.update(status="failed", error=str(exc))
    except asyncio.CancelledError:
        _pull.update(status="failed", error="cancelled")
        raise
    finally:
        await client.aclose()


@router.post("/api/system/models/pull", status_code=202)
async def pull_model(body: PullIn, settings: SettingsDep) -> dict[str, Any]:
    global _pull_task
    if body.model not in ALLOWED_MODELS:
        raise ApiError(
            400,
            "invalid_model",
            "VibeScan only uses its two supported models.",
            f"Pick one of: {', '.join(ALLOWED_MODELS)}.",
        )
    if _pull_task is not None and not _pull_task.done():
        raise ApiError(
            409, "busy", "A model is already downloading.", "Wait for it to finish first."
        )
    _pull.clear()
    _pull.update(
        model=body.model, status="starting", step="", completed=None, total=None, error=None
    )
    _pull_task = asyncio.create_task(_run_pull(settings.ollama_url, body.model))
    return _pull_state()


@router.get("/api/system/models/pull")
async def pull_status() -> dict[str, Any]:
    return _pull_state()
