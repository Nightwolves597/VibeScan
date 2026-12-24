"""GET /api/attestations/{kind}: the current ownership wording of a non-code scan kind."""

import dataclasses

from fastapi import APIRouter

from app.attest import ATTESTATION_TEXTS
from app.errors import ApiError

router = APIRouter(prefix="/api/attestations", tags=["attestations"])


@router.get("/{kind}")
async def show_attestation(kind: str) -> dict[str, str | None]:
    text = ATTESTATION_TEXTS.get(kind)
    if text is None:
        raise ApiError(
            404, "not_found", f"No ownership statement for {kind}", "Use network or email"
        )
    return dataclasses.asdict(text)
