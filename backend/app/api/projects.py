"""Projects API: list, detail, rename, merge and delete."""

import asyncio
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Response
from sqlalchemy import delete, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, sessionmaker

from app.api.deps import SessionFactoryDep, SettingsDep, get_runner
from app.api.scans import cancel_jobs, finish_purge, purge_scans
from app.api.schemas import (
    ProjectDetailOut,
    ProjectMergeIn,
    ProjectOut,
    ProjectPatchIn,
    ProjectsListOut,
)
from app.api.serializers import scan_ai_for, scan_to_out
from app.db.models import Project, ProjectAlias, Scan, Upload
from app.errors import ApiError
from app.findings.statuses import count_by_status
from app.projects import store

router = APIRouter(prefix="/api/projects", tags=["projects"])
RunnerDep = Annotated[Any, Depends(get_runner)]


def _not_found(exc: store.ProjectNotFound) -> ApiError:
    return ApiError(
        404,
        "not_found",
        f"No project {exc.project_id}",
        "It may have been merged into another project; refresh",
    )


def _name_taken(exc: store.ProjectNameTaken) -> ApiError:
    return ApiError(
        409,
        "conflict",
        f'A project named "{exc.name}" already exists',
        "Pick another name, or merge the two projects",
    )


def _merge_into_self() -> ApiError:
    return ApiError(
        409,
        "conflict",
        "A project cannot be merged into itself",
        "Choose a different project",
    )


def _list(sf: sessionmaker[Session]) -> list[dict]:
    with sf() as s:
        return store.list_projects(s)


@router.get("", response_model=ProjectsListOut)
async def list_projects(sf: SessionFactoryDep) -> dict:
    return {"items": await asyncio.to_thread(_list, sf)}


def _detail(sf: sessionmaker[Session], project_id: str) -> dict:
    with sf() as s:
        try:
            project = store.get_project(s, project_id)
        except store.ProjectNotFound as exc:
            raise _not_found(exc) from exc
        rows = s.execute(
            select(Scan, Upload.display_name)
            .outerjoin(Upload, Upload.id == Scan.upload_id)
            .where(Scan.project_id == project.id)
            .order_by(Scan.created_at.desc(), Scan.id.desc())
        ).all()
        ids = [scan.id for scan, _ in rows]
        counts = count_by_status(s, ids)
        ai = scan_ai_for(s, ids)
        return {
            **store.project_out(s, project),
            "scans": [
                scan_to_out(
                    scan,
                    name,
                    [],
                    project_name=project.name,
                    by_status=counts[scan.id],
                    ai=ai.get(scan.id),
                )
                for scan, name in rows
            ],
        }


@router.get("/{project_id}", response_model=ProjectDetailOut)
async def get_project(project_id: str, sf: SessionFactoryDep) -> dict:
    return await asyncio.to_thread(_detail, sf, project_id)


def _rename(sf: sessionmaker[Session], project_id: str, name: str) -> dict:
    with sf() as s:
        try:
            project = store.rename_project(s, project_id, name)
        except store.ProjectNotFound as exc:
            raise _not_found(exc) from exc
        except store.ProjectNameTaken as exc:
            raise _name_taken(exc) from exc
        s.commit()
        return store.project_out(s, project)


@router.patch("/{project_id}", response_model=ProjectOut)
async def rename_project(project_id: str, body: ProjectPatchIn, sf: SessionFactoryDep) -> dict:
    return await asyncio.to_thread(_rename, sf, project_id, body.name)


def _merge(sf: sessionmaker[Session], into_id: str, from_id: str) -> dict:
    with sf() as s:
        try:
            project = store.merge_projects(s, into_id, from_id)
        except store.ProjectNotFound as exc:
            raise _not_found(exc) from exc
        except store.MergeIntoSelf as exc:
            raise _merge_into_self() from exc
        s.commit()
        return store.project_out(s, project)


@router.post("/{project_id}/merge", response_model=ProjectOut)
async def merge_project(project_id: str, body: ProjectMergeIn, sf: SessionFactoryDep) -> dict:
    return await asyncio.to_thread(_merge, sf, project_id, body.from_)


def _delete(sf: sessionmaker[Session], settings, project_id: str, runner) -> None:
    """R48/R49: one write transaction locks the project row, deletes its scans (with all their
    rows), aliases and the project; after the commit, jobs are cancelled and disk cleaned."""
    with sf() as s:
        # A no-op write takes SQLite's write lock first: no scan can join the project between
        # reading its scans and deleting it.
        locked = s.execute(
            update(Project).where(Project.id == project_id).values(name=Project.name)
        )
        if locked.rowcount == 0:
            s.rollback()
            raise _not_found(store.ProjectNotFound(project_id))
        scan_ids = list(s.scalars(select(Scan.id).where(Scan.project_id == project_id)))
        try:
            rows = purge_scans(s, scan_ids)
            s.execute(delete(ProjectAlias).where(ProjectAlias.project_id == project_id))
            s.execute(delete(Project).where(Project.id == project_id))
            s.commit()
        except IntegrityError as exc:
            s.rollback()
            raise ApiError(
                409,
                "conflict",
                "The project changed while it was being deleted",
                "Refresh and try again",
            ) from exc
    # Rows first, then flags: a queued job finds no row and is skipped, a running one stops.
    cancel_jobs(runner, [r.scan_id for r in rows])
    finish_purge(sf, settings, rows)


@router.delete("/{project_id}", status_code=204, response_class=Response)
async def delete_project(
    project_id: str, sf: SessionFactoryDep, settings: SettingsDep, runner: RunnerDep
) -> Response:
    await asyncio.to_thread(_delete, sf, settings, project_id, runner)
    return Response(status_code=204)
