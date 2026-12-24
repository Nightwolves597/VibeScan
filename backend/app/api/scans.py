"""Scans API: create/list/detail/cancel/delete, paged findings, diagnostics."""

import asyncio
import inspect
import json
import logging
from typing import Annotated, Any, Literal, NamedTuple

from fastapi import APIRouter, Body, Depends, Query, Response
from fastapi.exceptions import RequestValidationError
from pydantic import ValidationError
from sqlalchemy import case, delete, func, or_, select, update

from app.api.deps import MAX_SQLITE_INT, SessionFactoryDep, SettingsDep, get_runner
from app.api.schemas import (
    REAL_CATEGORY_IDS,
    SEVERITIES,
    DiagnosticsOut,
    FindingsPage,
    ScanCreatedOut,
    ScanCreateIn,
    ScannerStatsOut,
    ScanOut,
    ScansDeletedOut,
    ScansDeleteIn,
    ScansListOut,
)
from app.api.serializers import (
    event_to_out,
    finding_ai_for,
    finding_to_out,
    scan_ai_for,
    scan_to_out,
)
from app.db.models import (
    CODE_KIND,
    AiCall,
    AiRun,
    Attestation,
    Finding,
    FindingAi,
    Project,
    Scan,
    ScanEvent,
    ScanFile,
    Upload,
    utcnow,
)
from app.db.settings_store import read_settings
from app.errors import ApiError
from app.findings.statuses import FINDING_STATUSES, count_by_status
from app.ids import new_id
from app.jobs import cleanup, hooks, kinds
from app.jobs.events import LEVELS
from app.jobs.kinds import CreateContext, ScanPlan
from app.projects.store import ProjectNameTaken, ProjectNotFound, resolve_project

log = logging.getLogger("vibescan.scans")

router = APIRouter(prefix="/api/scans", tags=["scans"])
RunnerDep = Annotated[Any, Depends(get_runner)]

FINISHED = ("done", "failed", "cancelled")
SEVERITY_RANK = case(
    {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}, value=Finding.severity, else_=9
)
EMPTY_SCANNER = {
    tool: {
        "returncode": None,
        "duration_s": 0.0,
        "timed_out": False,
        "killed_for_memory": False,
        "errors": [],
    }
    for tool in ("bandit", "semgrep")
}
# Detail event window (contract R39, R72): four buckets merged by id, so a long AI job, a burst of
# finding events or a network scan's connection lines never push the phase log out of the page.
LOG_EVENTS_WINDOW = 50
FINDING_EVENTS_WINDOW = 20
AI_EVENTS_WINDOW = 20
EGRESS_EVENTS_WINDOW = 20
AI_PHASE_PREFIX = "ai_"
# Rows that belong to a scan, children first (R55): deleted before the scan row itself.
SCAN_CHILD_MODELS = (AiCall, FindingAi, AiRun, Attestation, Finding, ScanEvent, ScanFile)
SortKey = Literal["severity", "file", "category"]


def _not_found(scan_id: str) -> ApiError:
    return ApiError(404, "not_found", f"No scan {scan_id}", "It may have been deleted; refresh")


def _create(sf, body: ScanCreateIn) -> str:
    with sf() as s:
        upload = s.get(Upload, body.upload_id)
        if upload is None:
            raise ApiError(
                404, "not_found", f"No upload {body.upload_id}", "Upload the project again"
            )
        if upload.status == "rejected":
            raise ApiError(
                409,
                "conflict",
                f"The upload was rejected: {upload.reject_reason}",
                "Fix the archive and upload it again",
            )
        if upload.stored_path is None:
            raise ApiError(
                409,
                "conflict",
                "This upload was already scanned and its archive deleted",
                "Upload the project again to run a new scan",
            )
        busy = s.scalar(
            select(Scan.id)
            .where(Scan.upload_id == upload.id, Scan.status.in_(("queued", "running")))
            .limit(1)
        )
        if busy is not None:
            raise ApiError(
                409,
                "conflict",
                "A scan of this upload is already queued or running",
                "Wait for it to finish, or cancel it first",
            )
        try:
            project = resolve_project(s, upload.display_name, body.project_id)
        except ProjectNotFound as exc:
            raise ApiError(
                404,
                "not_found",
                f"No project {exc.project_id}",
                "It may have been merged or renamed; pick the project again",
            ) from exc
        except ProjectNameTaken as exc:
            raise ApiError(
                409,
                "conflict",
                f'A project named "{exc.name}" already exists',
                "Upload again, or pick the project explicitly",
            ) from exc
        scan = Scan(
            id=new_id(),
            upload_id=upload.id,
            project_id=project.id,
            mode=body.mode,
            categories_json=json.dumps(
                body.categories if body.mode == "targeted" else list(REAL_CATEGORY_IDS)
            ),
            status="queued",
            phase="queued",
            progress_pct=0,
            ai_options_json=json.dumps(body.ai.model_dump()),
        )
        s.add(scan)
        s.commit()
        return scan.id


def _create_kind(sf, kind: str, plan: ScanPlan) -> str:
    """One transaction: the scan row, its attestation and the plan's egress events (R60)."""
    with sf() as s:
        scan = Scan(
            id=new_id(),
            kind=kind,
            mode=plan.mode,
            upload_id=None,
            project_id=None,
            categories_json=json.dumps(plan.categories),
            target_json=json.dumps(
                {**plan.target, "label": kinds.clamp_label(kind, plan.target.get("label"))}
            ),
            status="queued",
            phase="queued",
            progress_pct=0,
        )
        s.add(scan)
        s.flush()  # models have no relationship(): the parent row goes first
        a = plan.attestation
        s.add(
            Attestation(
                scan_id=scan.id,
                kind=kind,
                target=a.target,
                owned=True,
                retyped=a.retyped,
                confirmed_public=a.confirmed_public,
                text_version=a.text_version,
            )
        )
        for row in plan.egress:
            s.add(
                ScanEvent(
                    scan_id=scan.id,
                    type="egress",
                    phase="queued",
                    level=row.level,
                    message=row.message,
                    file=row.address,
                    progress_pct=None,
                )
            )
        s.commit()
        return scan.id


def _body_errors(exc: ValidationError) -> RequestValidationError:
    """A model validated by hand reports like a FastAPI body: `body.<field>: <msg>` hints."""
    return RequestValidationError([{**e, "loc": ("body", *e["loc"])} for e in exc.errors()])


def _worker_unavailable() -> ApiError:
    return ApiError(
        503,
        "worker_unavailable",
        "The scan worker is not running",
        "Restart VibeScan with the run script",
    )


def _check_plan(kind: str, plan: object) -> ScanPlan:
    """A malformed plan is a bug in the kind's lane: a 500, never a stored row."""
    if not isinstance(plan, ScanPlan):
        raise RuntimeError(f"scan kind {kind!r}: validate_payload returned {type(plan).__name__}")
    if not isinstance(plan.target, dict):
        raise RuntimeError(f"scan kind {kind!r}: target must be a dict")
    if any(row.level not in LEVELS for row in plan.egress):
        raise RuntimeError(f"scan kind {kind!r}: egress row with an unknown level")
    return plan


@router.post("", status_code=202, response_model=ScanCreatedOut)
async def create_scan(
    body: Annotated[Any, Body()],
    sf: SessionFactoryDep,
    settings: SettingsDep,
    runner: RunnerDep,
) -> dict:
    # A body that is not a JSON object takes the code path too, so it keeps today's hint.
    kind = body.get("kind", CODE_KIND) if isinstance(body, dict) else CODE_KIND
    if kind == CODE_KIND:  # today's path, unchanged (R60)
        if isinstance(body, dict):
            body = {k: v for k, v in body.items() if k != "kind"}
        try:
            # from_attributes, as FastAPI validates a body model: the same messages as before
            create = ScanCreateIn.model_validate(body, from_attributes=True)
        except ValidationError as exc:
            raise _body_errors(exc) from None
        if runner is None:
            raise _worker_unavailable()
        scan_id = await asyncio.to_thread(_create, sf, create)
        await runner.enqueue(scan_id)
        return {"scan_id": scan_id}
    spec = kinds.scan_kind(kind) if isinstance(kind, str) else None
    if spec is None:
        raise ApiError(
            422,
            "unknown_scan_kind",
            f"Unknown scan kind: {kind}",
            "Use one of: code, network, email",
        )
    if runner is None:
        raise _worker_unavailable()
    ctx = CreateContext(sf, settings, await asyncio.to_thread(read_settings, sf))
    try:
        if inspect.iscoroutinefunction(spec.validate_payload):
            plan = await spec.validate_payload(ctx, body)
        else:
            plan = await asyncio.to_thread(spec.validate_payload, ctx, body)
    except ValidationError as exc:
        raise _body_errors(exc) from None
    plan = _check_plan(spec.kind, plan)
    scan_id = await asyncio.to_thread(_create_kind, sf, spec.kind, plan)
    await runner.submit(spec.job_kind, scan_id)
    return {"scan_id": scan_id}


def _list(sf) -> list[dict]:
    with sf() as s:
        rows = s.execute(
            select(Scan, Upload.display_name, Project.name)
            .outerjoin(Upload, Upload.id == Scan.upload_id)
            .outerjoin(Project, Project.id == Scan.project_id)
            .order_by(Scan.created_at.desc(), Scan.id.desc())
        ).all()
        ids = [scan.id for scan, _, _ in rows]
        counts = count_by_status(s, ids)
        ai = scan_ai_for(s, ids)
        return [
            scan_to_out(
                scan,
                name,
                [],
                project_name=project_name,
                by_status=counts[scan.id],
                ai=ai.get(scan.id),
            )
            for scan, name, project_name in rows
        ]


@router.get("", response_model=ScansListOut)
async def list_scans(sf: SessionFactoryDep) -> dict:
    return {"items": await asyncio.to_thread(_list, sf)}


def _waiting_for(s, scan: Scan, runner) -> dict | None:
    """What a queued scan waits behind: the job the single worker is busy with."""
    if scan.status != "queued" or runner is None:
        return None
    busy = runner.busy()
    if busy is None:
        return None
    kind, key = busy
    if hooks.owns_scan(kind) and key == scan.id:
        return None
    behind = hooks.job_scan_id(kind, key)
    name = None
    other = s.get(Scan, behind) if behind is not None else None
    if other is not None and (other.kind or CODE_KIND) == CODE_KIND:
        upload = s.get(Upload, other.upload_id) if other.upload_id else None
        name = upload.display_name if upload else None
    elif other is not None:
        label = _json_object(other.target_json).get("label")
        name = label if isinstance(label, str) else None
    return {"kind": kind, "scan_id": behind, "display_name": name}


def recent_events(s, scan_id: str) -> list[ScanEvent]:
    """Last 50 plain non-AI events + last 20 finding, 20 AI and 20 egress events, by id."""
    is_ai = ScanEvent.phase.startswith(AI_PHASE_PREFIX, autoescape=True)
    buckets = (
        (ScanEvent.type.is_(None) & ~is_ai, LOG_EVENTS_WINDOW),
        (ScanEvent.type == "finding", FINDING_EVENTS_WINDOW),
        (is_ai, AI_EVENTS_WINDOW),
        (ScanEvent.type == "egress", EGRESS_EVENTS_WINDOW),
    )
    rows: dict[int, ScanEvent] = {}
    for clause, limit in buckets:
        stmt = (
            select(ScanEvent)
            .where(ScanEvent.scan_id == scan_id, clause)
            .order_by(ScanEvent.id.desc())
            .limit(limit)
        )
        for event in s.scalars(stmt):
            rows[event.id] = event
    return [rows[i] for i in sorted(rows)]


def _detail(sf, scan_id: str, runner=None) -> dict:
    with sf() as s:
        scan = s.get(Scan, scan_id)
        if scan is None:
            raise _not_found(scan_id)
        name = s.get(Upload, scan.upload_id).display_name if scan.upload_id else None
        project = s.get(Project, scan.project_id) if scan.project_id else None
        last = recent_events(s, scan_id)
        by_status = count_by_status(s, [scan_id])[scan_id]
        return scan_to_out(
            scan,
            name,
            last,
            project_name=project.name if project else None,
            by_status=by_status,
            ai=scan_ai_for(s, [scan_id]).get(scan_id),
            waiting_for=_waiting_for(s, scan, runner),
        )


@router.get("/{scan_id}", response_model=ScanOut)
async def get_scan(scan_id: str, sf: SessionFactoryDep, runner: RunnerDep) -> dict:
    return await asyncio.to_thread(_detail, sf, scan_id, runner)


def _cancel(sf, scan_id: str, runner) -> None:
    with sf() as s:
        scan = s.get(Scan, scan_id)
        if scan is None:
            raise _not_found(scan_id)
        if scan.status in FINISHED:
            raise ApiError(409, "conflict", f"Scan is already {scan.status}", "Nothing to cancel")
        if runner is not None and runner.is_active(scan_id):
            if runner.token_for(scan_id).is_set():
                raise ApiError(
                    409,
                    "conflict",
                    "Cancellation already requested",
                    "The scan stops as soon as the current step finishes",
                )
            # A queued scan is finished here, at once; the worker then skips the finished row.
            # Conditional on status so a scan the worker just started is only flagged.
            queued = s.execute(
                update(Scan)
                .where(Scan.id == scan_id, Scan.status == "queued")
                .values(status="cancelled", finished_at=utcnow())
            )
            if queued.rowcount:
                s.add(
                    ScanEvent(
                        scan_id=scan_id, phase="queued", level="warn", message="Cancelled by user"
                    )
                )
            s.commit()
            runner.request_cancel(scan_id)
            return
        # Queued but unknown to the worker (e.g. the server restarted): finish it here.
        scan.status = "cancelled"
        scan.finished_at = utcnow()
        s.add(
            ScanEvent(scan_id=scan_id, phase=scan.phase, level="warn", message="Cancelled by user")
        )
        s.commit()


@router.post("/{scan_id}/cancel", status_code=202)
async def cancel_scan(scan_id: str, sf: SessionFactoryDep, runner: RunnerDep) -> dict:
    await asyncio.to_thread(_cancel, sf, scan_id, runner)
    return {"status": "cancelling"}


def _delete(sf, settings, scan_id: str, runner) -> str | None:
    with sf() as s:
        scan = s.get(Scan, scan_id)
        if scan is None:
            raise _not_found(scan_id)
        workspace = scan.workspace_path
        upload_id = scan.upload_id
        # Conditional on the status at DELETE time (not at the read above): a queued scan that
        # the worker picks up in between must not lose its rows under it.
        idle = select(Scan.id).where(Scan.id == scan_id, Scan.status != "running")
        for model in SCAN_CHILD_MODELS:
            s.execute(delete(model).where(model.scan_id.in_(idle)))
        deleted = s.execute(delete(Scan).where(Scan.id == scan_id, Scan.status != "running"))
        if deleted.rowcount == 0:
            s.rollback()
            if s.get(Scan, scan_id) is None:
                raise _not_found(scan_id)
            raise ApiError(
                409, "conflict", "The scan is still running", "Cancel it first, then delete"
            )
        s.commit()
    if runner is not None:
        runner.request_cancel(scan_id)  # queued: the worker finds no row and skips it
        runner.request_cancel(hooks.ai_job_key(scan_id))  # its AI job, if any (R29)
    finish_purge(sf, settings, [Purged(scan_id, workspace, upload_id)])
    return workspace


@router.delete("/{scan_id}", status_code=204, response_class=Response)
async def delete_scan(
    scan_id: str, sf: SessionFactoryDep, settings: SettingsDep, runner: RunnerDep
) -> Response:
    await asyncio.to_thread(_delete, sf, settings, scan_id, runner)
    return Response(status_code=204)


PURGE_CHUNK = 500  # well under SQLite's bound-parameter limit


class Purged(NamedTuple):
    scan_id: str
    workspace: str | None
    upload_id: str | None


def cancel_jobs(runner, scan_ids: list[str]) -> None:
    """Flag each scan's job and its AI job (R29): a queued one is skipped, a running one stops."""
    if runner is None:
        return
    for scan_id in scan_ids:
        runner.request_cancel(scan_id)
        runner.request_cancel(hooks.ai_job_key(scan_id))


def purge_scans(s, scan_ids: list[str]) -> list[Purged]:
    """Delete these scans, whatever their status, and every row under them (R48).

    Unlike the single DELETE, a running scan is deleted too: the caller has already flagged its
    job with `cancel_jobs`, and the pipeline stops quietly once its row is gone. The caller
    commits, then calls `finish_purge` with the result.
    """
    rows: list[Purged] = []
    for start in range(0, len(scan_ids), PURGE_CHUNK):
        chunk = scan_ids[start : start + PURGE_CHUNK]
        rows += [
            Purged(*row)
            for row in s.execute(
                select(Scan.id, Scan.workspace_path, Scan.upload_id).where(Scan.id.in_(chunk))
            )
        ]
        for model in SCAN_CHILD_MODELS:
            s.execute(delete(model).where(model.scan_id.in_(chunk)))
        s.execute(delete(Scan).where(Scan.id.in_(chunk)))
    return rows


def finish_purge(sf, settings, rows: list[Purged]) -> None:
    """After the commit: remove the workspaces, then every upload no scan still uses (R48)."""
    cleanup.remove_workspaces(settings.ws_dir, [(r.scan_id, r.workspace) for r in rows])
    try:
        cleanup.remove_unused_uploads(sf, settings.uploads_dir, {r.upload_id for r in rows})
    except Exception:  # the scans are gone: leftovers are the orphan sweep's job, not a 500
        log.warning("could not remove the uploads of deleted scans", exc_info=True)


def _delete_many(sf, settings, ids: list[str], runner) -> dict:
    wanted = list(dict.fromkeys(ids))
    with sf() as s:
        found = set(s.scalars(select(Scan.id).where(Scan.id.in_(wanted))))
    cancel_jobs(runner, [i for i in wanted if i in found])  # first: R48
    with sf() as s:
        rows = purge_scans(s, wanted)
        s.commit()
    finish_purge(sf, settings, rows)
    deleted = {r.scan_id for r in rows}
    return {"deleted": len(deleted), "not_found": [i for i in wanted if i not in deleted]}


@router.post("/delete", response_model=ScansDeletedOut)
async def delete_scans(
    body: ScansDeleteIn, sf: SessionFactoryDep, settings: SettingsDep, runner: RunnerDep
) -> dict:
    return await asyncio.to_thread(_delete_many, sf, settings, body.ids, runner)


STATUS_FILTER_VALUES = FINDING_STATUSES


def parse_csv_filter(value: str | None, allowed: tuple[str, ...], name: str) -> list[str]:
    """Split a comma-separated filter; an empty list means no filter."""
    items = dict.fromkeys(i for i in (part.strip() for part in (value or "").split(",")) if i)
    for item in items:
        if item not in allowed:
            raise ApiError(
                422,
                "validation_error",
                f"Unknown {name}: {item}",
                f"Use any of: {', '.join(allowed)}",
            )
    return list(items)


def _findings(
    sf,
    scan_id: str,
    *,
    offset: int,
    limit: int,
    severity,
    category,
    source,
    status,
    rule,
    q,
    sort: str,
) -> dict:
    with sf() as s:
        if s.get(Scan, scan_id) is None:
            raise _not_found(scan_id)
        stmt = select(Finding).where(Finding.scan_id == scan_id)
        for column, value in (
            (Finding.category, category),
            (Finding.source_tool, source),
            (Finding.rule_id, rule),
        ):
            if value:
                stmt = stmt.where(column == value)
        for column, values in ((Finding.severity, severity), (Finding.status, status)):
            if values:
                stmt = stmt.where(column.in_(values))
        if q:
            needle = f"%{q.lower()}%"
            stmt = stmt.where(
                or_(
                    func.lower(Finding.title).like(needle),
                    func.lower(func.coalesce(Finding.file, "")).like(needle),
                    func.lower(Finding.snippet).like(needle),
                )
            )
        total = s.scalar(select(func.count()).select_from(stmt.subquery())) or 0
        by_file = (Finding.file.asc().nulls_last(), Finding.line_start.asc().nulls_last())
        if sort == "file":
            order = (*by_file, SEVERITY_RANK)
        elif sort == "category":
            order = (Finding.category.asc(), SEVERITY_RANK, *by_file)
        else:
            order = (SEVERITY_RANK, *by_file)
        rows = s.scalars(stmt.order_by(*order, Finding.id).offset(offset).limit(limit)).all()
        ai = finding_ai_for(s, [f.id for f in rows])
        return {"total": total, "items": [finding_to_out(f, ai=ai.get(f.id)) for f in rows]}


@router.get("/{scan_id}/findings", response_model=FindingsPage)
async def list_findings(
    scan_id: str,
    sf: SessionFactoryDep,
    offset: Annotated[int, Query(ge=0, le=MAX_SQLITE_INT)] = 0,
    limit: Annotated[int, Query(ge=1, le=500)] = 50,
    severity: str | None = None,
    category: str | None = None,
    source: str | None = None,
    status: str | None = None,
    rule: str | None = None,
    q: Annotated[str | None, Query(max_length=200)] = None,
    sort: SortKey = "severity",
) -> dict:
    severities = parse_csv_filter(severity, SEVERITIES, "severity")
    statuses = parse_csv_filter(status, STATUS_FILTER_VALUES, "status")
    return await asyncio.to_thread(
        _findings,
        sf,
        scan_id,
        offset=offset,
        limit=limit,
        severity=severities,
        category=category,
        source=source,
        status=statuses,
        rule=rule,
        q=q,
        sort=sort,
    )


def _json_object(text: str | None) -> dict:
    try:
        value = json.loads(text or "{}")
    except ValueError:
        return {}
    return value if isinstance(value, dict) else {}


DIAGNOSTICS_OWN_KEYS = ("bandit", "semgrep", "analyzer", "hooks")  # the rest go to `extra`


def _diagnostics(sf, scan_id: str) -> dict:
    with sf() as s:
        scan = s.get(Scan, scan_id)
        if scan is None:
            raise _not_found(scan_id)
        files = s.scalars(
            select(ScanFile).where(ScanFile.scan_id == scan_id).order_by(ScanFile.rel_path)
        ).all()
        events = s.scalars(
            select(ScanEvent).where(ScanEvent.scan_id == scan_id).order_by(ScanEvent.id)
        ).all()
        try:
            summary = json.loads(scan.summary_json or "{}")
        except ValueError:
            summary = {}
        if not isinstance(summary, dict):
            summary = {}
        per_scanner = _json_object(scan.diagnostics_json)
        extra = {k: v for k, v in per_scanner.items() if k not in DIAGNOSTICS_OWN_KEYS}
        summary_scanner = summary.get("scanner")
        if not isinstance(summary_scanner, dict):
            summary_scanner = {}
        scanner = {
            tool: per_scanner.get(tool) or summary_scanner.get(tool) or EMPTY_SCANNER[tool]
            for tool in ("bandit", "semgrep")
        }
        # R104 (M3 spec §7.4): the analyzer's block, only when the scan stored a well-formed one.
        analyzer = per_scanner.get("analyzer") or summary_scanner.get("analyzer")
        if isinstance(analyzer, dict):
            try:
                ScannerStatsOut.model_validate(analyzer)
            except ValidationError:
                analyzer = None
            if analyzer is not None:
                scanner["analyzer"] = analyzer
        return {
            "files": [
                {
                    "rel_path": f.rel_path,
                    "language": f.language,
                    "size_bytes": f.size_bytes,
                    "line_count": f.line_count,
                    "skipped_reason": f.skipped_reason,
                }
                for f in files
            ],
            "events": [event_to_out(e) for e in events],
            "scanner": scanner,
            "hooks": _json_object(scan.diagnostics_json).get("hooks") or {},
            "extra": extra,
        }


@router.get("/{scan_id}/diagnostics", response_model=DiagnosticsOut)
async def get_diagnostics(scan_id: str, sf: SessionFactoryDep) -> dict:
    return await asyncio.to_thread(_diagnostics, sf, scan_id)
