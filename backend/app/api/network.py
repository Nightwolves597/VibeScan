"""Network API: the policy, this computer, the public allow-list, a scan's results and its egress.

An optional router (R78): `app.main` includes it when this module imports. Nothing here opens
a connection: the policy only builds TLS contexts and "this computer" only reads the local
listener table. The allow-list is written only here, through `write_settings` (R79).
"""

import asyncio
import dataclasses
import json
import threading
from datetime import UTC, datetime
from typing import Annotated, Any

from fastapi import APIRouter, Query
from sqlalchemy import func, select

from app import netpolicy
from app.api.deps import MAX_SQLITE_INT, SessionFactoryDep, SettingsDep
from app.attest import ATTESTATION_TEXTS
from app.db.models import Attestation, Finding, Scan, ScanEvent
from app.db.settings_store import read_settings, write_settings
from app.errors import ApiError
from app.network import gate, local, summary, tls_check
from app.network.api_models import AllowlistIn
from app.network.ports import NEVER_SEND_PORTS, PORT_PLAN

router = APIRouter(tags=["network"])

ALLOWLIST_MAX = 50
EGRESS_PAGE_MAX = 1000
NETWORK_KIND = "network"

# One writer at a time: two adds racing would otherwise both read the old list.
_ALLOWLIST_LOCK = threading.Lock()


def _iso(moment: datetime | None) -> str | None:
    """ISO-8601 UTC with a `Z`, as the response models write datetimes."""
    if moment is None:
        return None
    return moment.astimezone(UTC).isoformat().replace("+00:00", "Z")


def _json_object(text: str | None) -> dict[str, Any]:
    try:
        value = json.loads(text or "{}")
    except ValueError:
        return {}
    return value if isinstance(value, dict) else {}


def _scan_not_found(scan_id: str) -> ApiError:
    return ApiError(404, "not_found", f"No scan {scan_id}", "It may have been deleted; refresh")


# ---- policy and this computer -----------------------------------------------------------------


def _allowlist(app_settings: dict[str, object]) -> list[str]:
    entries = app_settings.get("network_allowlist") or []
    if not isinstance(entries, list | tuple):
        return []
    return sorted({e for e in entries if isinstance(e, str)})


def _caps() -> dict[str, dict[str, Any]]:
    return {
        scope: {
            "concurrency": caps.concurrency,
            "connections": caps.max_connections,
            "http": caps.max_http,
            "tls": caps.max_tls,
            "wall_s": caps.wall_s,
        }
        for scope, caps in netpolicy.NETWORK_CAPS.items()
    }


@router.get("/api/network/policy")
async def network_policy(sf: SessionFactoryDep, settings: SettingsDep) -> dict[str, Any]:
    app_settings = await asyncio.to_thread(read_settings, sf)
    switch = netpolicy.network_switch(settings, app_settings)
    wording = ATTESTATION_TEXTS[NETWORK_KIND]
    local_tls = await asyncio.to_thread(tls_check.local_tls)  # builds contexts, never connects
    return {
        "enabled": switch.allowed,
        "hard_off": bool(settings.network_off),
        "wording": {
            "version": wording.text_version,
            "explanation": wording.explanation,
            "statement": wording.statement,
            "public_text": wording.public_text,
        },
        "allowlist": _allowlist(app_settings),
        "caps": _caps(),
        "ports": [{"port": p.port, "service": p.service, "family": p.family} for p in PORT_PLAN],
        "never_send_ports": sorted(NEVER_SEND_PORTS),
        "local_tls": dataclasses.asdict(local_tls),
    }


def _self(settings) -> dict[str, Any]:
    return local.self_summary(local.local_view(settings))


@router.get("/api/network/self")
async def network_self(settings: SettingsDep) -> dict[str, Any]:
    return await asyncio.to_thread(_self, settings)


# ---- the public allow-list --------------------------------------------------------------------


def _allowlist_entry(raw: str) -> str:
    """The normalised name or IP literal to store, or the API error refusing it (decision 13)."""
    parsed = gate.parse_host(raw)
    decision = netpolicy.check_target(NETWORK_KIND, parsed.text)
    if not decision.allowed:
        raise gate.refusal(decision)
    if decision.reason_code not in ("name_ok", "public"):  # loopback or private
        raise ApiError(
            422,
            "invalid_target",
            "Only internet addresses need to be on this list",
            "This computer and your local network are allowed without it",
        )
    return parsed.text


def _add(sf, entry: str) -> list[str]:
    with _ALLOWLIST_LOCK:
        current = _allowlist(read_settings(sf))
        if entry in current:
            return current
        if len(current) >= ALLOWLIST_MAX:
            raise ApiError(
                409,
                "conflict",
                f"The list is full ({ALLOWLIST_MAX} servers)",
                "Remove a server you no longer check",
            )
        stored = write_settings(sf, {"network_allowlist": sorted([*current, entry])})
        return _allowlist(stored)


def _key(raw: str) -> str:
    try:
        return gate.parse_host(raw).text
    except ApiError:
        return gate.normalise(raw)


def _remove(sf, raw: str) -> list[str]:
    key = _key(raw)
    with _ALLOWLIST_LOCK:
        current = _allowlist(read_settings(sf))
        if key not in current:
            raise ApiError(404, "not_found", "That server is not on the list", "Reload the page")
        kept = [e for e in current if e != key]
        stored = write_settings(sf, {"network_allowlist": kept})
        return _allowlist(stored)


@router.post("/api/network/allowlist")
async def add_to_allowlist(body: AllowlistIn, sf: SessionFactoryDep) -> dict[str, list[str]]:
    if body.confirm is not True:
        raise ApiError(
            422,
            "confirmation_required",
            "Confirm that this server is yours",
            "Tick the box to add it",
        )
    entry = _allowlist_entry(body.host)
    return {"allowlist": await asyncio.to_thread(_add, sf, entry)}


@router.delete("/api/network/allowlist/{host}")
async def remove_from_allowlist(host: str, sf: SessionFactoryDep) -> dict[str, list[str]]:
    return {"allowlist": await asyncio.to_thread(_remove, sf, host)}


# ---- a scan's results and egress --------------------------------------------------------------


def _port_number(value: object) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _finding_ids(s, scan_id: str) -> dict[tuple[str, int], list[int]]:
    """This scan's finding ids by `(evidence.ip, evidence.port)`, in id order."""
    by_port: dict[tuple[str, int], list[int]] = {}
    rows = s.execute(
        select(Finding.id, Finding.evidence_json)
        .where(Finding.scan_id == scan_id)
        .order_by(Finding.id)
    )
    for finding_id, evidence_json in rows:
        evidence = _json_object(evidence_json)
        ip, port = evidence.get("ip"), _port_number(evidence.get("port"))
        if isinstance(ip, str) and port is not None:
            by_port.setdefault((ip, port), []).append(finding_id)
    return by_port


def _with_finding_ids(doc: dict[str, Any], by_port: dict[tuple[str, int], list[int]]) -> None:
    targets = doc.get("targets")
    if not isinstance(targets, list):
        return
    for target in targets:
        if not isinstance(target, dict) or not isinstance(target.get("ports"), list):
            continue
        ip = target.get("ip")
        for port in target["ports"]:
            if isinstance(port, dict):
                number = _port_number(port.get("port"))
                found = by_port.get((ip, number), []) if isinstance(ip, str) else []
                port["finding_ids"] = list(found)


def _results(sf, scan_id: str) -> dict[str, Any]:
    with sf() as s:
        scan = s.get(Scan, scan_id)
        if scan is None:
            raise _scan_not_found(scan_id)
        if scan.kind != NETWORK_KIND:
            raise ApiError(
                409,
                "not_a_network_scan",
                "This scan is not a network check",
                "Open its results page instead",
            )
        doc = _json_object(scan.network_json) or {"version": summary.DOC_VERSION, "targets": []}
        att = s.scalars(select(Attestation).where(Attestation.scan_id == scan_id).limit(1)).first()
        target = _json_object(scan.target_json)
        _with_finding_ids(doc, _finding_ids(s, scan_id))
    scope = target.get("scope")
    doc["attestation"] = {
        "text_version": att.text_version if att else None,
        "created_at": _iso(att.created_at) if att else None,
        "scope": scope if isinstance(scope, str) else None,
        "confirmed_public": att.confirmed_public if att else None,
    }
    return doc


@router.get("/api/scans/{scan_id}/network")
async def scan_network(scan_id: str, sf: SessionFactoryDep) -> dict[str, Any]:
    return await asyncio.to_thread(_results, sf, scan_id)


def _egress(sf, scan_id: str, offset: int, limit: int) -> dict[str, Any]:
    with sf() as s:
        if s.get(Scan, scan_id) is None:
            raise _scan_not_found(scan_id)
        where = (ScanEvent.scan_id == scan_id, ScanEvent.type == "egress")
        total = s.scalar(select(func.count()).select_from(ScanEvent).where(*where)) or 0
        rows = s.scalars(
            select(ScanEvent).where(*where).order_by(ScanEvent.id).offset(offset).limit(limit)
        ).all()
        items = [
            {
                "ts": _iso(e.ts),
                "address": e.file,
                "phase": e.phase,
                "level": e.level,
                "message": e.message,
            }
            for e in rows
        ]
    return {"total": total, "items": items}


@router.get("/api/scans/{scan_id}/egress")
async def scan_egress(
    scan_id: str,
    sf: SessionFactoryDep,
    offset: Annotated[int, Query(ge=0, le=MAX_SQLITE_INT)] = 0,
    limit: Annotated[int, Query(ge=1, le=EGRESS_PAGE_MAX)] = 200,
) -> dict[str, Any]:
    return await asyncio.to_thread(_egress, sf, scan_id, offset, limit)
