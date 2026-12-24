"""Stats API: the home screen's overview metrics."""

import asyncio

from fastapi import APIRouter
from sqlalchemy.orm import Session, sessionmaker

from app.api.deps import SessionFactoryDep
from app.api.schemas import StatsOverviewOut
from app.db.models import utcnow
from app.projects.stats import overview

router = APIRouter(prefix="/api/stats", tags=["stats"])


def _overview(sf: sessionmaker[Session]) -> dict:
    with sf() as s:
        return overview(s, utcnow())


@router.get("/overview", response_model=StatsOverviewOut)
async def get_overview(sf: SessionFactoryDep) -> dict:
    return await asyncio.to_thread(_overview, sf)
