# Reports router, guarded where it is included (VibeScan golden fixture).
from fastapi import APIRouter

router = APIRouter()


@router.get("/revenue")
def revenue():
    return {"total": 0}


@router.post("/export")
def export():
    return {"queued": True}
