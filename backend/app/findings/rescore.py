"""Re-summary seam (`ctx.rescore`): recompute a stored summary from the scan's current findings."""

import json

from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from app.db.models import Finding, Scan
from app.findings.scoring import compute_summary
from app.findings.statuses import count_by_status


def rescore_summary(sf: sessionmaker[Session], scan_id: str, ai_stats: dict | None = None) -> dict:
    """Recompute risk, grade and counts over all of the scan's findings (displayed severities).

    Returns `{}` and writes nothing when the scan is missing or was never summarised. Keys the
    recompute does not produce (`coverage_reasons`, `files_scanned`, ...) survive; `ai_stats`
    replaces `summary.ai` when given. One session, one commit.
    """
    with sf() as s:
        scan = s.get(Scan, scan_id)
        if scan is None:
            return {}
        try:
            old = json.loads(scan.summary_json)
        except (TypeError, ValueError):
            return {}
        if not isinstance(old, dict) or not old:
            return {}
        rows = s.scalars(select(Finding).where(Finding.scan_id == scan_id)).all()
        core = compute_summary(
            rows,
            old.get("coverage", {}),
            {
                "scanner_errors": old.get("scanner_errors", []),
                "scanner": old.get("scanner", {}),
                "ai": ai_stats if ai_stats is not None else old.get("ai", {}),
            },
        )
        new = {**old, **core}
        new["by_status"] = count_by_status(s, [scan_id])[scan_id]
        scan.summary_json = json.dumps(new)
        s.commit()
        return new
