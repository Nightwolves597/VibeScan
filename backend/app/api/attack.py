"""Attack my app: probe an app running on this computer for common vulnerabilities.

GET    /api/attack/targets       apps listening on this computer (to pick from)
POST   /api/attack               start an attack on a localhost URL
GET    /api/attack               past and running attacks
GET    /api/attack/{id}          one attack with its findings
POST   /api/attack/{id}/cancel   stop a running attack
DELETE /api/attack/{id}          forget an attack
"""

from __future__ import annotations

import asyncio
from typing import Any

from fastapi import APIRouter, Request
from pydantic import BaseModel, Field

from app.api.deps import SettingsDep
from app.config import Settings
from app.errors import ApiError
from app.network import local
from app.network.attack import discover, report
from app.network.attack.store import AttackStore
from app.network.attack.target import TargetError, parse_target

router = APIRouter(tags=["attack"])

_stores: dict[str, AttackStore] = {}

# Ports that are almost never a web app you wrote; hidden from the picker.
SYSTEM_PORTS = {135, 139, 445, 5040, 7680, 49664, 49665, 49666, 49667, 49668, 49669, 49670}
COMMON_DEV_PORTS = (
    3000,
    3001,
    5173,
    5174,
    4200,
    8080,
    8000,
    8001,
    5000,
    5001,
    4000,
    8888,
    9000,
    3333,
    1337,
    80,
    443,
)


def _store(settings) -> AttackStore:
    key = str(settings.data_dir)
    if key not in _stores:
        _stores[key] = AttackStore(settings.data_dir)
    return _stores[key]


class AttackIn(BaseModel):
    url: str = Field(max_length=2048)
    confirm_own_app: bool = False
    # Optional: a test account on the app, so the login checks run against a real sign-in.
    test_user: str = Field(default="", max_length=200)
    test_password: str = Field(default="", max_length=200)


def _on_real_port(request: Request, settings: Settings) -> Settings:
    """Settings with the port this server really listens on.

    The run scripts take the first free port in 8000-8010 without telling the settings, so
    settings.port can name somebody else's app while VibeScan itself looks like a target.
    """
    server = request.scope.get("server")
    if not server or not server[1]:
        return settings
    return settings.model_copy(update={"port": server[1]})


@router.get("/api/attack/targets")
async def attack_targets(request: Request, settings: SettingsDep) -> dict[str, Any]:
    settings = _on_real_port(request, settings)
    view = await asyncio.to_thread(local.local_view, settings)
    rows: dict[int, dict[str, Any]] = {}
    for listener in view.listeners:
        port = listener.port
        if port in SYSTEM_PORTS or port in rows:
            continue
        own = listener.own or local.own_label(port, settings)
        rows[port] = {
            "port": port,
            "process": listener.process,
            "url": f"http://localhost:{port}",
            "own": own,
            "exposed": listener.bind == "exposed",
            "pid": listener.pid,
        }

    # Ask each candidate (not our own services) whether it speaks HTTP, and what it is.
    async def enrich(row: dict[str, Any]) -> None:
        if row["own"]:
            return
        found = await discover.web_app(row["port"], row.get("pid"))
        if found is not None:
            row["is_web"] = True
            row["url"] = found["url"]
            row["title"] = found["title"]
            row["framework"] = found["framework"]
            row["framework_name"] = found["framework_name"]

    await asyncio.gather(*(enrich(row) for row in rows.values()))

    def rank(row: dict[str, Any]) -> tuple[int, int, int, int]:
        return (
            0 if row.get("is_web") else 1,  # real web apps first
            1 if row["own"] else 0,
            COMMON_DEV_PORTS.index(row["port"])
            if row["port"] in COMMON_DEV_PORTS
            else len(COMMON_DEV_PORTS),
            row["port"],
        )

    items = sorted(rows.values(), key=rank)
    for row in items:
        row.pop("pid", None)
    return {"items": items[:30], "source": view.listeners_source}


@router.post("/api/attack", status_code=202)
async def start_attack(
    body: AttackIn, request: Request, settings: SettingsDep
) -> dict[str, Any]:
    try:
        target = parse_target(body.url)
    except TargetError as exc:
        raise ApiError(400, "invalid_target", exc.message, exc.hint) from exc
    if not body.confirm_own_app:
        raise ApiError(
            400,
            "confirm_required",
            "Confirm that this is your own app.",
            "Tick the box that says the app is yours. Only attack apps you own.",
        )
    own = local.own_label(target.port, _on_real_port(request, settings))
    if own:
        raise ApiError(
            400,
            "own_service",
            f"That port is {own}.",
            "Pick the port of the app you are building, for example 3000 or 5173.",
        )
    store = _store(settings)
    if (running := store.busy()) is not None:
        raise ApiError(
            409,
            "busy",
            f"An attack on {running.target} is still running.",
            "Wait for it to finish or stop it first.",
        )
    run = store.start(target, test_user=body.test_user.strip(), test_password=body.test_password)
    return run.summary()


@router.get("/api/attack")
async def list_attacks(settings: SettingsDep) -> dict[str, Any]:
    return {"items": _store(settings).list()}


@router.get("/api/attack/{run_id}")
async def get_attack(run_id: str, settings: SettingsDep) -> dict[str, Any]:
    store = _store(settings)
    doc = store.get(run_id)
    if doc is None:
        raise ApiError(404, "not_found", "That attack was not found.", "It may have been deleted.")
    if doc.get("status") == "done":
        previous = store.previous(run_id, doc["target"])
        if previous is not None:
            doc["compared"] = report.compare(doc, previous)
    return doc


@router.post("/api/attack/{run_id}/cancel", status_code=202)
async def cancel_attack(run_id: str, settings: SettingsDep) -> dict[str, Any]:
    if not _store(settings).cancel(run_id):
        raise ApiError(409, "not_running", "That attack is not running.", "")
    return {"id": run_id, "status": "cancelling"}


@router.delete("/api/attack/{run_id}", status_code=204)
async def delete_attack(run_id: str, settings: SettingsDep) -> None:
    if not _store(settings).delete(run_id):
        raise ApiError(404, "not_found", "That attack was not found.", "")
