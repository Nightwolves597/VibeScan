"""Project rows: the ProjectOut derivation, listing, aliases, rename and merge.

Store functions never commit; the routes do. Names are matched through app.projects.keys (casefold
in Python), never through SQL NOCASE (ASCII only).
"""

import json

from sqlalchemy import func, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.db.models import CODE_KIND, Finding, Project, ProjectAlias, Scan
from app.findings.statuses import OPEN_STATUSES
from app.ids import new_id
from app.projects.keys import name_key, project_display_name, project_key

GRADE_ORDER = "ABCDF"
GRADES_SHOWN = 8


class ProjectNotFound(Exception):
    def __init__(self, project_id: str) -> None:
        super().__init__(project_id)
        self.project_id = project_id


class ProjectNameTaken(Exception):
    def __init__(self, name: str) -> None:
        super().__init__(name)
        self.name = name


class MergeIntoSelf(Exception):
    pass


def scan_grade(scan: Scan) -> str | None:
    """The grade stored in the scan summary; None when missing, ungraded or unreadable."""
    try:
        summary = json.loads(scan.summary_json or "{}")
    except ValueError:
        return None
    grade = summary.get("grade") if isinstance(summary, dict) else None
    return grade if isinstance(grade, str) else None


def _project_scans(s: Session, project_id: str) -> list[Scan]:
    return list(
        s.scalars(
            select(Scan)
            .where(Scan.project_id == project_id, Scan.kind == CODE_KIND)
            .order_by(Scan.created_at, Scan.id)
        )
    )


def project_out(s: Session, project: Project) -> dict:
    scans = _project_scans(s, project.id)
    done = [scan for scan in scans if scan.status == "done"]
    newest = scans[-1] if scans else None
    newest_done = done[-1] if done else None
    done_grades = [scan_grade(scan) for scan in done]
    open_count = 0
    if newest_done is not None:
        open_count = s.scalar(
            select(func.count())
            .select_from(Finding)
            .where(Finding.scan_id == newest_done.id, Finding.status.in_(OPEN_STATUSES))
        )
    return {
        "id": project.id,
        "name": project.name,
        "created_at": project.created_at,
        "scan_count": len(scans),
        "latest_scan_id": newest.id if newest else None,
        "latest_status": newest.status if newest else None,
        "latest_grade": done_grades[-1] if done_grades else None,
        "grades": done_grades[-GRADES_SHOWN:],
        "first_grade": next((g for g in done_grades if g is not None), None),
        "last_scanned_at": newest.created_at if newest else None,
        "open_count": open_count or 0,
    }


def list_projects(s: Session) -> list[dict]:
    rows = [project_out(s, p) for p in s.scalars(select(Project))]
    rows.sort(key=lambda r: name_key(r["name"]))
    # Stable second pass: newest scan first, projects without scans last (ties keep name order).
    scanned = sorted(
        (r for r in rows if r["last_scanned_at"] is not None),
        key=lambda r: r["last_scanned_at"],
        reverse=True,
    )
    return scanned + [r for r in rows if r["last_scanned_at"] is None]


def latest_done_scan_ids(s: Session) -> dict[str, str]:
    """Project id -> id of its newest done code scan (by created_at, id as the tie-break)."""
    rows = s.execute(
        select(Scan.project_id, Scan.id)
        .where(Scan.status == "done", Scan.project_id.is_not(None), Scan.kind == CODE_KIND)
        .order_by(Scan.created_at, Scan.id)
    )
    return {project_id: scan_id for project_id, scan_id in rows}


def add_alias(s: Session, name: str, project_id: str) -> None:
    s.merge(ProjectAlias(alias_name=project_key(name), project_id=project_id))


def get_project(s: Session, project_id: str) -> Project:
    project = s.get(Project, project_id)
    if project is None:
        raise ProjectNotFound(project_id)
    return project


def find_project_for_name(s: Session, display_name: str | None) -> Project | None:
    """The project an upload name belongs to: an alias row first, then a name match. Names compare
    in Python, because SQL NOCASE folds ASCII only. The stored name is compared whole (name_key)
    as well as through project_key: project_display_name is not idempotent ("Shop - Copy (2)" is
    stored as "Shop - Copy", which project_key would reduce again to "shop"), and any two names
    that clash under NOCASE are equal after casefold, so the insert can never violate UNIQUE."""
    key = project_key(display_name)
    alias = s.get(ProjectAlias, key)
    if alias is not None:
        return s.get(Project, alias.project_id)
    projects = list(s.scalars(select(Project).order_by(Project.created_at, Project.id)))
    for project in projects:
        if project_key(project.name) == key or name_key(project.name) == key:
            return project
    return None


def resolve_project(s: Session, display_name: str | None, project_id: str | None) -> Project:
    """The project a new scan joins: the given id, else a match by name, else a new project."""
    if project_id is not None:
        return get_project(s, project_id)
    project = find_project_for_name(s, display_name)
    if project is None:
        project = Project(id=new_id(), name=project_display_name(display_name))
        try:
            with s.begin_nested():
                s.add(project)
                s.flush()
        except IntegrityError as exc:  # a name clash the key matching missed
            raise ProjectNameTaken(project.name) from exc
        add_alias(s, display_name, project.id)  # later uploads of this file hit the alias path
        s.flush()
    return project


def rename_project(s: Session, project_id: str, name: str) -> Project:
    project = get_project(s, project_id)
    name = name.strip()
    key = name_key(name)
    for other in s.scalars(select(Project).where(Project.id != project_id)):
        if name_key(other.name) == key:
            raise ProjectNameTaken(name)
    old_name = project.name
    if old_name != name:
        add_alias(s, old_name, project.id)
    project.name = name
    s.flush()
    return project


def merge_projects(s: Session, into_id: str, from_id: str) -> Project:
    into = get_project(s, into_id)
    source = get_project(s, from_id)
    if into.id == source.id:
        raise MergeIntoSelf()
    s.execute(update(Scan).where(Scan.project_id == source.id).values(project_id=into.id))
    s.execute(
        update(ProjectAlias).where(ProjectAlias.project_id == source.id).values(project_id=into.id)
    )
    add_alias(s, source.name, into.id)
    s.flush()
    s.delete(source)
    s.flush()
    return into
