"""AI endpoints: re-run, cancel, status, calibrate and the raw calls of a finding (R19).

Every request/response model of these routes lives here; the nested shapes that existing
responses carry (``FindingAiOut``, ``ScanAiOut``) stay in ``api/schemas.py``.
"""

import asyncio
import json
import threading
from datetime import UTC, datetime
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Path
from pydantic import BaseModel, ConfigDict, StrictBool, model_validator
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from app.ai import calibrate, job, models, runs
from app.ai.client import AiCallError, AiTimeouts, OllamaClient
from app.api.deps import MAX_SQLITE_INT, SessionFactoryDep, SettingsDep, get_runner
from app.db.models import AiCall, AiRun, Finding, Scan, ScanEvent
from app.db.settings_store import read_settings
from app.errors import ApiError
from app.jobs import cleanup
from app.jobs.hooks import ai_job_key, job_scan_id

router = APIRouter(prefix="/api", tags=["ai"])
RunnerDep = Annotated[Any, Depends(get_runner)]
FindingId = Annotated[int, Path(ge=1, le=MAX_SQLITE_INT)]

CALIBRATE_KIND = "ai_calibrate"
CALIBRATE_KEY = "ai:calibrate"
MODEL_ORDER = (models.MODEL_7B, models.MODEL_SMALL)
CALL_KINDS = ("triage", "review")

# Spec §10.3 copy for the reasons an AI request is refused before any work starts.
REASON_HINTS: dict[str, str] = {
    "ollama_unreachable": (
        "The local AI (Ollama) is not running. Start VibeScan with run.cmd, then press Re-run AI."
    ),
    "ollama_outdated": (
        "Ollama {version} is too old for AI explanations (needs 0.40.4 or newer). "
        "Run setup again to update it."
    ),
    "model_missing": "No AI model is installed. Run setup again to download it.",
    "model_not_allowed": (
        "This model runs in the cloud, so VibeScan will not send it your code. "
        "Pick a local one in My PC."
    ),
    "model_not_chat": "This model cannot write answers. Pick another one in My PC.",
    "server_unreachable": (
        "The AI app you picked is not answering. Open it and start its local server, "
        "or pick another AI in My PC."
    ),
    "server_needs_key": (
        "The AI app you picked asks for an API key. Turn the key off in its server settings."
    ),
    "server_no_model": (
        "The AI app you picked does not have that model any more. Pick one in My PC."
    ),
    "low_memory": (
        "Not enough free memory for the AI model. Close other apps, then press Re-run AI."
    ),
}

# One re-run at a time decides "busy" and writes its run row (requests race in threads).
_RERUN_LOCK = threading.Lock()


# -- models (contract "M4 endpoints") ----------------------------------------------------------


class AiRerunIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    triage: StrictBool = True
    review: StrictBool = True
    force: StrictBool = False

    @model_validator(mode="after")
    def _one_pass_at_least(self) -> "AiRerunIn":
        if not (self.triage or self.review):
            raise ValueError("turn on triage, review or both")
        return self


class AiRerunOut(BaseModel):
    scan_id: str
    ai_run_id: int
    state: Literal["queued"]


class AiCancelOut(BaseModel):
    status: Literal["cancelling"]


class AiCalibrateOut(BaseModel):
    status: Literal["queued"]


class AiOllamaOut(BaseModel):
    reachable: bool
    version: str | None
    version_ok: bool
    min_version: str


class AiCalibrationOut(BaseModel):
    gen_tok_s: float
    prefill_tok_s: float
    calibrated_at: datetime | None


class AiModelOut(BaseModel):
    tag: str
    installed: bool
    recommended: bool
    ram_ok: bool
    size_bytes: int | None
    digest: str | None
    calibration: AiCalibrationOut | None


class AiRamOut(BaseModel):
    total_bytes: int
    available_bytes: int


class AiBusyOut(BaseModel):
    kind: str
    key: str
    scan_id: str | None


class AiStatusOut(BaseModel):
    ready: bool
    reason: str | None
    ollama: AiOllamaOut
    models: list[AiModelOut]
    selected: str | None
    server: str | None = None
    force_cpu: bool
    ram: AiRamOut
    busy: AiBusyOut | None
    calibration_job: Literal["idle", "queued", "running", "failed"]
    calibration_error: str | None


class AiCallOut(BaseModel):
    kind: Literal["triage", "review"]
    at: datetime
    model: str
    prompt: str
    response: str
    prompt_tokens: int | None
    eval_tokens: int | None
    duration_ms: int | None
    done_reason: str | None
    outcome: str


class AiCallsOut(BaseModel):
    items: list[AiCallOut]


# -- shared helpers ----------------------------------------------------------------------------


def reason_hint(reason: str | None, version: str | None = None) -> str:
    template = REASON_HINTS.get(reason or "", "")
    return template.replace("{version}", version or "unknown")


def _scan_not_found(scan_id: str) -> ApiError:
    return ApiError(404, "not_found", f"No scan {scan_id}", "It may have been deleted; refresh")


def _worker_unavailable() -> ApiError:
    return ApiError(
        503,
        "worker_unavailable",
        "The scan worker is not running",
        "Restart VibeScan with the run script",
    )


def _ai_busy(message: str) -> ApiError:
    return ApiError(409, "ai_busy", message, "Wait for it to finish, or stop it first")


def _stored_tag(values: dict) -> str | None:
    tag = values.get("model_tag")
    return tag if isinstance(tag, str) else None


async def _require_ready(url: str, values: dict) -> None:
    ready = await models.quick_check(url, _stored_tag(values), models.server_of(values))
    if not ready.ready:
        raise ApiError(
            409,
            "ai_unavailable",
            "The local AI is not ready",
            reason_hint(ready.reason, ready.version),
        )


# -- POST /api/scans/{scan_id}/ai-rerun --------------------------------------------------------


def _rerun_checks(sf: sessionmaker[Session], scan_id: str) -> None:
    """Plan decision 16, the database part: scan exists → mode → finished."""
    with sf() as s:
        scan = s.get(Scan, scan_id)
        if scan is None:
            raise _scan_not_found(scan_id)
        if scan.mode not in job.SUPPORTED_MODES:
            raise ApiError(
                422,
                "unsupported_mode",
                "The local AI does not check this kind of scan.",
                "Run a full or targeted scan to use the AI",
            )
        if scan.status != "done":
            raise ApiError(
                409,
                "scan_not_finished",
                f"The scan is {scan.status}",
                "Wait for the scan to finish, then press Re-run AI",
            )
        _raise_if_swept(s, scan)


def _raise_if_swept(s: Session, scan: Scan) -> None:
    """R49: 409 `workspace_gone` when the retention sweep has removed this scan's code."""
    if scan.workspace_path is not None:
        return
    swept = s.scalars(
        select(ScanEvent.message)
        .where(ScanEvent.scan_id == scan.id, ScanEvent.type == cleanup.SWEPT_EVENT_TYPE)
        .order_by(ScanEvent.id.desc())
        .limit(1)
    ).first()
    if swept is not None:
        raise ApiError(409, "workspace_gone", swept, "Rescan the project to explain it again")


def _has_active_run(sf: sessionmaker[Session], scan_id: str) -> bool:
    with sf() as s:
        return runs.active_run(s, scan_id) is not None


def _ai_job_active(runner, scan_id: str) -> bool:
    return bool(runner.is_active(ai_job_key(scan_id)))


def _create_rerun(
    sf: sessionmaker[Session], runner, scan_id: str, body: AiRerunIn, budget_s: int
) -> int:
    with _RERUN_LOCK:
        with sf() as s:
            if s.get(Scan, scan_id) is None:
                raise _scan_not_found(scan_id)
            if runs.active_run(s, scan_id) is not None:
                raise _ai_busy("The AI is already queued or working on this scan")
        if _ai_job_active(runner, scan_id):
            raise _ai_busy("The AI is already queued or working on this scan")
        run_id = runs.create_run(
            sf,
            scan_id,
            trigger="rerun",
            requested={"triage": body.triage, "review": body.review},
            budget_s=budget_s,
            force=body.force,
        )
        # Re-read after the run row is committed. The sweep only clears a workspace while no AI
        # run is queued or running, and SQLite orders the two writes: either it cleared it
        # before our insert (seen here) or it will leave it alone (R49).
        with sf() as s:
            scan = s.get(Scan, scan_id)
            try:
                if scan is not None:
                    _raise_if_swept(s, scan)
            except ApiError:
                runs.finish_run(sf, run_id, "skipped", "workspace_missing")
                raise
        return run_id


@router.post("/scans/{scan_id}/ai-rerun", status_code=202, response_model=AiRerunOut)
async def ai_rerun(
    scan_id: str,
    body: AiRerunIn,
    sf: SessionFactoryDep,
    settings: SettingsDep,
    runner: RunnerDep,
) -> dict:
    await asyncio.to_thread(_rerun_checks, sf, scan_id)
    if runner is None:
        raise _worker_unavailable()
    busy = await asyncio.to_thread(_has_active_run, sf, scan_id)
    if busy or _ai_job_active(runner, scan_id):
        raise _ai_busy("The AI is already queued or working on this scan")
    values = await asyncio.to_thread(read_settings, sf)
    await _require_ready(settings.ollama_url, values)
    run_id = await asyncio.to_thread(
        _create_rerun, sf, runner, scan_id, body, job._budget_s(values)
    )
    try:
        await runner.submit(job.AI_RUN_KIND, ai_job_key(scan_id))  # FIFO: no priority lane
    except RuntimeError as exc:
        await asyncio.to_thread(runs.finish_run, sf, run_id, "skipped", "not_started")
        raise _worker_unavailable() from exc
    return {"scan_id": scan_id, "ai_run_id": run_id, "state": "queued"}


# -- POST /api/scans/{scan_id}/ai-cancel -------------------------------------------------------


def _cancel(sf: sessionmaker[Session], runner, scan_id: str) -> None:
    key = ai_job_key(scan_id)
    with sf() as s:
        if s.get(Scan, scan_id) is None:
            raise _scan_not_found(scan_id)
        run = runs.active_run(s, scan_id)
        if run is None:
            raise ApiError(
                409,
                "ai_not_running",
                "The AI is not queued or working on this scan",
                "Nothing to stop",
            )
        run_id, status = run.id, run.status
    orphan = runner is None or not runner.is_active(key)
    if status == "queued" or orphan:
        # Finished at once: the job skips a run that is no longer queued when it starts.
        runs.finish_run(sf, run_id, "cancelled", "cancelled_by_user")
    if runner is not None:
        runner.request_cancel(key)


@router.post("/scans/{scan_id}/ai-cancel", status_code=202, response_model=AiCancelOut)
async def ai_cancel(scan_id: str, sf: SessionFactoryDep, runner: RunnerDep) -> dict:
    await asyncio.to_thread(_cancel, sf, runner, scan_id)
    return {"status": "cancelling"}


# -- GET /api/ai/status ------------------------------------------------------------------------


def _quick_client(url: str) -> OllamaClient:
    timeout = models.QUICK_CHECK_TIMEOUT_S
    return OllamaClient(
        url,
        timeouts=AiTimeouts(
            connect=timeout, read=timeout, write=timeout, pool=timeout, total=timeout
        ),
    )


async def _loaded_names(url: str) -> set[str]:
    client = _quick_client(url)
    try:
        async with asyncio.timeout(models.QUICK_CHECK_TIMEOUT_S):
            loaded = await client.ps()
    except (AiCallError, TimeoutError):
        return set()
    finally:
        await client.aclose()
    return {str(m.get("name") or m.get("model")) for m in loaded}


def _parse_stamp(value: object) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        stamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return stamp if stamp.tzinfo is not None else stamp.replace(tzinfo=UTC)


def _calibration(values: dict, tag: str) -> dict | None:
    speeds, calibrated = calibrate.stored_speeds(values, tag)
    if not calibrated:
        return None
    return {
        "gen_tok_s": speeds.gen_tok_s,
        "prefill_tok_s": speeds.prefill_tok_s,
        "calibrated_at": _parse_stamp(values.get("calibrated_at")),
    }


def _int_or_none(value: object) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _model_rows(
    values: dict, ready: models.Readiness, loaded: set[str], total: int, available: int
) -> list[dict]:
    """VibeScan's own two models first (when Ollama is in use), then everything else."""
    installed = ready.installed
    tier = models.choose_tier(total) if ready.server is None else None
    own = MODEL_ORDER if ready.server is None else ()
    rows = []
    for tag in (*own, *sorted(t for t in installed if t not in own)):
        entry = installed.get(tag) or {}
        digest = entry.get("digest")
        rows.append(
            {
                "tag": tag,
                "installed": tag in installed,
                "recommended": tag == tier,
                "ram_ok": models.ram_ok(
                    tag, loaded=loaded, available=available, size=_int_or_none(entry.get("size"))
                ),
                "size_bytes": _int_or_none(entry.get("size")),
                "digest": digest if isinstance(digest, str) else None,
                "calibration": _calibration(values, tag),
            }
        )
    return rows


def _busy(runner) -> dict | None:
    busy = runner.busy() if runner is not None else None
    if busy is None:
        return None
    kind, key = busy
    return {"kind": kind, "key": key, "scan_id": job_scan_id(kind, key)}


def _calibration_job(runner) -> str:
    if runner is not None:
        busy = runner.busy()
        if busy is not None and busy[0] == CALIBRATE_KIND:
            return "running"
        if any(kind == CALIBRATE_KIND for kind, _key in runner.pending()):
            return "queued"
    return "failed" if calibrate.last_error is not None else "idle"


@router.get("/ai/status", response_model=AiStatusOut)
async def ai_status(sf: SessionFactoryDep, settings: SettingsDep, runner: RunnerDep) -> dict:
    values = await asyncio.to_thread(read_settings, sf)
    ready = await models.quick_check(
        settings.ollama_url, _stored_tag(values), models.server_of(values)
    )
    loaded = await _loaded_names(settings.ollama_url) if ready.version else set()
    total, available = models.total_ram(), models.available_ram()
    return {
        "ready": ready.ready,
        "reason": ready.reason,
        "ollama": {
            "reachable": ready.reachable,
            "version": ready.version,
            "version_ok": ready.version_ok,
            "min_version": models.MIN_OLLAMA_VERSION_TEXT,
        },
        "models": _model_rows(values, ready, loaded, total, available),
        "selected": (
            ready.model or models.resolve_model(_stored_tag(values), ready.installed, total)
            if ready.server is None
            else ready.model
        ),
        "server": ready.server,
        "force_cpu": values.get("ai_force_cpu") is not False,
        "ram": {"total_bytes": total, "available_bytes": available},
        "busy": _busy(runner),
        "calibration_job": _calibration_job(runner),
        "calibration_error": calibrate.last_error,
    }


# -- POST /api/ai/calibrate --------------------------------------------------------------------


@router.post("/ai/calibrate", status_code=202, response_model=AiCalibrateOut)
async def ai_calibrate(sf: SessionFactoryDep, settings: SettingsDep, runner: RunnerDep) -> dict:
    if runner is None:
        raise _worker_unavailable()
    if runner.busy() is not None or runner.pending():
        raise _ai_busy("VibeScan is busy with a scan or the AI")
    values = await asyncio.to_thread(read_settings, sf)
    await _require_ready(settings.ollama_url, values)
    if runner.busy() is not None or runner.pending():  # something queued while we checked
        raise _ai_busy("VibeScan is busy with a scan or the AI")
    try:
        await runner.submit(CALIBRATE_KIND, CALIBRATE_KEY)
    except RuntimeError as exc:
        raise _worker_unavailable() from exc
    return {"status": "queued"}


# -- GET /api/findings/{finding_id}/ai/calls ---------------------------------------------------


def _ids(raw: str | None) -> list:
    try:
        value = json.loads(raw or "[]")
    except ValueError:
        return []
    return value if isinstance(value, list) else []


def _calls(sf: sessionmaker[Session], finding_id: int) -> dict:
    with sf() as s:
        finding = s.get(Finding, finding_id)
        if finding is None:
            raise ApiError(
                404,
                "not_found",
                f"No finding {finding_id}",
                "The scan it belonged to may have been deleted",
            )
        rows = s.execute(
            select(AiCall, AiRun.model)
            .join(AiRun, AiRun.id == AiCall.run_id)
            .where(AiCall.scan_id == finding.scan_id, AiCall.kind.in_(CALL_KINDS))
            .order_by(AiCall.created_at.desc(), AiCall.id.desc())
        ).all()
        items = [
            {
                "kind": call.kind,
                "at": call.created_at,
                "model": model or "",
                "prompt": call.prompt_text,
                "response": call.response_text,
                "prompt_tokens": call.prompt_tokens,
                "eval_tokens": call.eval_tokens,
                "duration_ms": call.duration_ms,
                "done_reason": call.done_reason,
                "outcome": call.outcome,
            }
            for call, model in rows
            if finding_id in _ids(call.finding_ids_json)
        ]
        return {"items": items}


@router.get("/findings/{finding_id}/ai/calls", response_model=AiCallsOut)
async def ai_calls(finding_id: FindingId, sf: SessionFactoryDep) -> dict:
    return await asyncio.to_thread(_calls, sf, finding_id)
