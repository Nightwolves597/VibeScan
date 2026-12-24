"""Finding triage statuses and the groups the rest of the backend reasons about."""

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.db.models import Finding

FINDING_STATUSES = ("open", "confirmed", "fixed", "false_positive", "accepted_risk", "dismissed")
OPEN_STATUSES = ("open", "confirmed")
DONE_STATUSES = ("fixed", "false_positive", "accepted_risk", "dismissed")
# Statuses a rescan copies onto a matching new finding; `fixed` is never carried forward.
CARRY_STATUSES = ("false_positive", "accepted_risk", "dismissed")
_CHUNK = 500


def count_by_status(s: Session, scan_ids: list[str]) -> dict[str, dict[str, int]]:
    """Findings per status for each scan id; every id gets all six statuses (zeros included)."""
    counts = {sid: dict.fromkeys(FINDING_STATUSES, 0) for sid in scan_ids}
    if not scan_ids:
        return counts
    for i in range(0, len(scan_ids), _CHUNK):  # keep each IN (...) well under SQLite's limit
        rows = s.execute(
            select(Finding.scan_id, Finding.status, func.count())
            .where(Finding.scan_id.in_(scan_ids[i : i + _CHUNK]))
            .group_by(Finding.scan_id, Finding.status)
        )
        for scan_id, status, n in rows:
            if status in counts[scan_id]:
                counts[scan_id][status] = n
    return counts
