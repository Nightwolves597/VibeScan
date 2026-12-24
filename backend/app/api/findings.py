"""Findings API: detail and triage (status + note)."""

import asyncio
from typing import Annotated

from fastapi import APIRouter, Path
from sqlalchemy.orm import Session, sessionmaker

from app.api.deps import MAX_SQLITE_INT, SessionFactoryDep
from app.api.schemas import FindingOut, FindingPatchIn
from app.api.serializers import finding_ai_for, finding_to_out
from app.db.models import Finding, utcnow
from app.errors import ApiError

router = APIRouter(prefix="/api/findings", tags=["findings"])
FindingId = Annotated[int, Path(ge=1, le=MAX_SQLITE_INT)]


def _not_found(finding_id: int) -> ApiError:
    return ApiError(
        404,
        "not_found",
        f"No finding {finding_id}",
        "The scan it belonged to may have been deleted",
    )


def _get(sf: sessionmaker[Session], finding_id: int) -> dict:
    with sf() as s:
        f = s.get(Finding, finding_id)
        if f is None:
            raise _not_found(finding_id)
        return finding_to_out(f, ai=finding_ai_for(s, [f.id]).get(f.id))


@router.get("/{finding_id}", response_model=FindingOut)
async def get_finding(finding_id: FindingId, sf: SessionFactoryDep) -> dict:
    return await asyncio.to_thread(_get, sf, finding_id)


def _patch(sf: sessionmaker[Session], finding_id: int, patch: FindingPatchIn) -> dict:
    with sf() as s:
        f = s.get(Finding, finding_id)
        if f is None:
            raise _not_found(finding_id)
        if patch.status != f.status:
            f.status = patch.status
            f.status_changed_at = utcnow()
        if "note" in patch.model_fields_set:
            f.note = patch.note
        s.commit()
        s.refresh(f)
        return finding_to_out(f, ai=finding_ai_for(s, [f.id]).get(f.id))


@router.patch("/{finding_id}", response_model=FindingOut)
async def update_finding(
    finding_id: FindingId, patch: FindingPatchIn, sf: SessionFactoryDep
) -> dict:
    return await asyncio.to_thread(_patch, sf, finding_id, patch)
