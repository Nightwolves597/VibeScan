"""Test helpers that insert ORM rows straight through a session factory and return the new id."""

import json
from datetime import UTC, datetime

from app.db.models import Finding, Project, Scan, Upload
from app.ids import new_id

NOW = datetime(2026, 10, 29, 12, 0, tzinfo=UTC)
FINISHED_STATUSES = ("done", "failed", "cancelled")


def seed_project(sf, name: str, *, created_at: datetime = NOW) -> str:
    with sf() as s:
        project = Project(id=new_id(), name=name, created_at=created_at)
        s.add(project)
        s.commit()
        return project.id


def seed_scan(
    sf,
    project_id: str | None,
    *,
    status: str = "done",
    grade: str | None = "B",
    created_at: datetime = NOW,
    finished_at: datetime | None = None,
    display_name: str | None = None,
    coverage: dict[str, str] | None = None,
    kind: str = "code",
    target: dict | None = None,
) -> str:
    with sf() as s:
        upload_id = None
        if display_name is not None:
            upload = Upload(
                id=new_id(),
                display_name=display_name,
                size_bytes=1,
                sha256="0" * 64,
                kind="zip",
                status="accepted",
                created_at=created_at,
            )
            s.add(upload)
            s.flush()  # models have no relationship(): the parent row goes first
            upload_id = upload.id
        if status == "done":
            summary = {
                "grade": grade,
                "incomplete": grade is None,
                "total": 0,
                "coverage": coverage or {"injection": "ran"},
            }
        else:
            summary = {}
        if finished_at is None and status in FINISHED_STATUSES:
            finished_at = created_at
        scan = Scan(
            id=new_id(),
            upload_id=upload_id,
            mode="full" if kind == "code" else kind,
            kind=kind,
            target_json=json.dumps(target) if target is not None else "{}",
            status=status,
            phase=status,
            progress_pct=100 if status == "done" else 0,
            summary_json=json.dumps(summary) if status == "done" else "{}",
            created_at=created_at,
            finished_at=finished_at,
            project_id=project_id,
        )
        s.add(scan)
        s.commit()
        return scan.id


def seed_finding(
    sf,
    scan_id: str,
    *,
    fingerprint: str,
    severity: str = "high",
    status: str = "open",
    category: str = "injection",
    rule_id: str = "B608",
    source_tool: str = "bandit",
    title: str = "SQL",
    status_changed_at: datetime | None = None,
    resolved_at: datetime | None = None,
    file: str | None = None,
    line_start: int | None = None,
    line_end: int | None = None,
    snippet: str = "",
    context: list[str] | None = None,
    evidence: dict | None = None,
) -> int:
    with sf() as s:
        finding = Finding(
            scan_id=scan_id,
            fingerprint=fingerprint,
            category=category,
            title=title,
            severity=severity,
            confidence="high",
            source_tool=source_tool,
            rule_id=rule_id,
            file=file,
            line_start=line_start,
            line_end=line_end,
            snippet=snippet,
            context_json=json.dumps(context or []),
            evidence_json=json.dumps(evidence or {}),
            status=status,
            status_changed_at=status_changed_at,
            resolved_at=resolved_at,
        )
        s.add(finding)
        s.commit()
        return finding.id
