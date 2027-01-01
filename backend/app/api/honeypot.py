"""Honeypots: fake services that record attackers, and trap code for your own website.

GET    /api/honeypots                 your honeypots, plus the types you can add
POST   /api/honeypots                 add one and start it
GET    /api/honeypots/{id}            one honeypot with its attack log
POST   /api/honeypots/{id}/start      start listening
POST   /api/honeypots/{id}/stop       stop listening
POST   /api/honeypots/{id}/test       send a harmless test attack to it
DELETE /api/honeypots/{id}/events     empty the attack log
DELETE /api/honeypots/{id}            remove it and its log
POST   /api/honeypots/website-code    code that adds a trap to your website or server
"""

from __future__ import annotations

from typing import Any, Literal

from fastapi import APIRouter, Request
from pydantic import BaseModel, Field

from app.api.deps import SettingsDep
from app.errors import ApiError
from app.honeypot import sitecode
from app.honeypot.catalog import BY_ID, TYPES, clean_options
from app.honeypot.manager import Honeypot, HoneypotError, HoneypotManager
from app.network import local

router = APIRouter(tags=["honeypot"])

CONFLICTS = {"port_in_use", "port_not_allowed", "too_many", "not_running", "test_running"}


def _manager(request: Request) -> HoneypotManager:
    return request.app.state.honeypots


def _pot(request: Request, pot_id: str) -> Honeypot:
    pot = _manager(request).items.get(pot_id)
    if pot is None:
        raise ApiError(404, "not_found", "That honeypot was not found.", "It may be deleted.")
    return pot


def _api_error(exc: HoneypotError) -> ApiError:
    return ApiError(409 if exc.code in CONFLICTS else 500, exc.code, exc.message, exc.hint)


class HoneypotIn(BaseModel):
    type: str = Field(max_length=20)
    name: str = Field(default="", max_length=60)
    port: int = Field(ge=1, le=65535)
    exposure: Literal["local", "network"] = "local"
    confirm_exposed: bool = False
    response: Literal["watch", "slow", "block"] = "watch"
    alert_after: int = Field(default=5, ge=2, le=100)
    keep_passwords: bool = True
    autostart: bool = False
    options: dict[str, str] = Field(default_factory=dict, max_length=10)


class WebsiteCodeIn(BaseModel):
    target: Literal["express", "nextjs", "flask", "fastapi", "django", "php", "ssh"]
    traps: list[Literal["login", "files", "form"]] = Field(
        default_factory=lambda: ["login", "files", "form"], max_length=3
    )
    response: Literal["watch", "slow", "block"] = "watch"
    visitor: Literal["direct", "proxy", "cloudflare"] = "direct"
    ssh_port: int = Field(default=2222, ge=1, le=65535)


@router.get("/api/honeypots")
async def list_honeypots(request: Request) -> dict[str, Any]:
    pots = sorted(_manager(request).items.values(), key=lambda p: -p.config["created_at"])
    return {"items": [p.summary() for p in pots], "types": [t.to_json() for t in TYPES]}


@router.post("/api/honeypots", status_code=201)
async def add_honeypot(body: HoneypotIn, request: Request, settings: SettingsDep) -> dict[str, Any]:
    if body.type not in BY_ID:
        raise ApiError(400, "unknown_type", "Pick one of the listed honeypot types.")
    try:
        options = clean_options(body.type, body.options)
    except ValueError as exc:
        raise ApiError(400, "bad_option", str(exc)) from exc
    if body.exposure == "network" and not body.confirm_exposed:
        raise ApiError(
            400,
            "confirm_required",
            "Confirm that other devices may connect to this honeypot.",
            "Tick the box, or keep it on this computer only.",
        )
    if own := local.own_label(body.port, settings):
        raise ApiError(400, "own_service", f"That port is {own}.", "Pick another port.")
    config = body.model_dump(exclude={"confirm_exposed"})
    config["name"] = body.name.strip() or BY_ID[body.type].label
    config["options"] = options
    try:
        pot = await _manager(request).create(config)
    except HoneypotError as exc:
        raise _api_error(exc) from exc
    return pot.summary()


@router.post("/api/honeypots/website-code")
async def website_code(body: WebsiteCodeIn) -> dict[str, Any]:
    if body.target != "ssh" and not body.traps:
        raise ApiError(400, "no_traps", "Pick at least one trap.")
    if body.target != "ssh" and body.response == "slow":
        raise ApiError(
            400,
            "bad_option",
            "Slowing attackers down only works for SSH.",
            "On a website it would tie up your own server. Pick watch or block.",
        )
    return sitecode.build(body.target, set(body.traps), body.response, body.visitor, body.ssh_port)


@router.get("/api/honeypots/{pot_id}")
async def get_honeypot(pot_id: str, request: Request) -> dict[str, Any]:
    pot = _pot(request, pot_id)
    return {**pot.summary(), **pot.recorder.stats(), "events": pot.recorder.latest()}


@router.post("/api/honeypots/{pot_id}/start")
async def start_honeypot(pot_id: str, request: Request) -> dict[str, Any]:
    pot = _pot(request, pot_id)
    try:
        await pot.start()
    except HoneypotError as exc:
        raise _api_error(exc) from exc
    return pot.summary()


@router.post("/api/honeypots/{pot_id}/stop")
async def stop_honeypot(pot_id: str, request: Request) -> dict[str, Any]:
    pot = _pot(request, pot_id)
    await pot.stop()
    return pot.summary()


@router.post("/api/honeypots/{pot_id}/test", status_code=202)
async def test_honeypot(pot_id: str, request: Request) -> dict[str, Any]:
    pot = _pot(request, pot_id)
    try:
        pot.start_test()
    except HoneypotError as exc:
        raise _api_error(exc) from exc
    return pot.summary()


@router.delete("/api/honeypots/{pot_id}/events", status_code=204)
async def clear_events(pot_id: str, request: Request) -> None:
    _pot(request, pot_id).recorder.clear()


@router.delete("/api/honeypots/{pot_id}", status_code=204)
async def delete_honeypot(pot_id: str, request: Request) -> None:
    _pot(request, pot_id)
    await _manager(request).delete(pot_id)
