"""Home-screen metrics: one read-only query set over the latest done scan of every project."""

from datetime import datetime, timedelta

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.schemas import SEVERITIES
from app.db.models import CODE_KIND, Finding, Scan
from app.findings.statuses import OPEN_STATUSES
from app.projects.store import GRADE_ORDER, latest_done_scan_ids, list_projects

FIXED_WINDOW = timedelta(days=7)
TOP_RULES_LIMIT = 50  # the frontend groups these into families


def _open_findings_filter(s: Session) -> tuple:
    """Where-clauses selecting open findings of each project's latest done scan."""
    return (
        Finding.scan_id.in_(list(latest_done_scan_ids(s).values())),
        Finding.status.in_(OPEN_STATUSES),
    )


def _open_by_severity(s: Session, scope: tuple) -> dict[str, int]:
    counts = dict.fromkeys(SEVERITIES, 0)
    rows = s.execute(
        select(Finding.severity, func.count()).where(*scope).group_by(Finding.severity)
    )
    for severity, count in rows:
        if severity in counts:
            counts[severity] = count
    return counts


def _top_rules(s: Session, scope: tuple) -> list[dict]:
    count = func.count()
    groups = s.execute(
        select(
            Finding.rule_id, Finding.source_tool, count, func.min(Finding.id), func.max(Finding.id)
        )
        .where(*scope)
        .group_by(Finding.rule_id, Finding.source_tool)
        .order_by(count.desc(), Finding.rule_id, Finding.source_tool)
        .limit(TOP_RULES_LIMIT)
    ).all()
    titles = dict(
        s.execute(
            select(Finding.id, Finding.title).where(Finding.id.in_([g[3] for g in groups]))
        ).all()
    )
    return [
        {
            "rule_id": rule_id,
            "scanner": tool,
            "count": n,
            "title": titles[first_id],
            "sample_finding_id": last_id,
        }
        for rule_id, tool, n, first_id, last_id in groups
    ]


def _fixed_since(s: Session, cutoff: datetime) -> int:
    """Each finding counts once: a manual "fixed" mark, or a rescan that no longer found it.
    Code scans only (R65): network and email findings never move the dashboard."""
    marked = s.scalar(
        select(func.count())
        .select_from(Finding)
        .join(Scan, Scan.id == Finding.scan_id)
        .where(
            Scan.kind == CODE_KIND,
            Finding.status == "fixed",
            Finding.status_changed_at >= cutoff,
        )
    )
    gone = s.scalar(
        select(func.count())
        .select_from(Finding)
        .join(Scan, Scan.id == Finding.scan_id)
        .where(Scan.kind == CODE_KIND, Finding.status != "fixed", Finding.resolved_at >= cutoff)
    )
    return (marked or 0) + (gone or 0)


def _projects_summary(s: Session) -> dict:
    projects = list_projects(s)
    grades = [p["latest_grade"] for p in projects if p["latest_grade"] is not None]
    ranked = sorted(grades, key=GRADE_ORDER.index)
    return {
        "count": len(projects),
        "best_grade": ranked[0] if ranked else None,
        "worst_grade": ranked[-1] if ranked else None,
    }


def overview(s: Session, now: datetime) -> dict:
    scope = _open_findings_filter(s)
    return {
        "has_scans": s.scalar(
            select(func.count())
            .select_from(Scan)
            .where(Scan.status == "done", Scan.kind == CODE_KIND)
        )
        > 0,
        "open_by_severity": _open_by_severity(s, scope),
        "fixed_last_7_days": _fixed_since(s, now - FIXED_WINDOW),
        "top_rules": _top_rules(s, scope),
        "projects": _projects_summary(s),
    }
