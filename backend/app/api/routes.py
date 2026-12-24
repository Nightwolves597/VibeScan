"""Route inventory API (M3 spec §9.1): the stored `routes_json` of a code scan, filtered and paged.

Read-only. The document is written once per scan by the analyzer phase; this module parses it,
links the scan's findings to routes through `evidence.route_ids` and never touches the upload.
"""

import asyncio
import json
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Query
from pydantic import BaseModel, Field
from sqlalchemy import or_, select

from app.analyzers.classify import RATE_CLASSES, SENSITIVE_CLASSES
from app.api.deps import SessionFactoryDep
from app.api.scans import SEVERITY_RANK, _not_found
from app.api.schemas import RoutesSummaryOut
from app.db.models import CODE_KIND, Finding, Scan

router = APIRouter(prefix="/api/scans", tags=["routes"])

RouteFramework = Literal["flask", "fastapi", "django", "express", "nextjs", "sveltekit", "nuxt"]
RouteFlag = Literal[
    "unauthenticated",
    "no_rate_limit",
    "sensitive",
    "mutating",
    "admin",
    "debug",
    "has_findings",
    "unknown",
]
PageStatus = Literal["ran", "partial", "skipped", "pending", "not_run"]
DOC_STATUSES = ("ran", "partial", "skipped")
PENDING_STATUSES = ("queued", "running")
FINDINGS_PER_ROUTE = 10
ROUTE_IDS_LIKE = '%"route_ids"%'


class RouteEvidenceOut(BaseModel):
    marker: str
    scope: str
    strength: str
    file: str | None = None
    line: int | None = None


class RouteStateOut(BaseModel):
    state: str
    evidence: list[RouteEvidenceOut] = Field(default_factory=list)


class RouteFindingOut(BaseModel):
    id: int
    rule_id: str
    title: str
    severity: str
    status: str


class RouteOut(BaseModel):
    id: str
    app_id: str
    framework: str
    kind: str
    methods: list[str]
    path: str
    path_status: str
    handler: str | None
    file: str
    line: int
    handler_line: int | None
    auth: RouteStateOut
    rate_limit: RouteStateOut
    csrf: RouteStateOut
    body: list[str]
    body_limit: str | None
    mutating: bool
    classes: list[str]
    login_handler: bool
    test_code: bool
    confidence: str
    findings: list[RouteFindingOut]  # ≤ 10, severity order; linked through evidence.route_ids


class RouteAppOut(BaseModel):
    id: str
    framework: str
    root: str
    entry_file: str
    entry_line: int
    routes: int
    guards: list[RouteEvidenceOut] = Field(default_factory=list)
    limiters: list[RouteEvidenceOut] = Field(default_factory=list)
    csrf_global: str = "unknown"
    mfa_markers: list[str] = Field(default_factory=list)
    idp: list[str] = Field(default_factory=list)


class UnsupportedFrameworkOut(BaseModel):
    key: str
    label: str
    files: int
    sample_file: str | None = None


class RoutesPageOut(BaseModel):
    status: PageStatus
    reason: str | None
    summary: RoutesSummaryOut
    apps: list[RouteAppOut]
    unsupported: list[UnsupportedFrameworkOut]
    edge: dict[str, Any]  # {"auth": bool, "limit": bool, "files": [...]}
    truncated: bool
    total: int  # after filters
    items: list[RouteOut]


def _empty(status: str) -> dict:
    return {
        "status": status,
        "reason": None,
        "summary": {"status": status},
        "apps": [],
        "unsupported": [],
        "edge": {"auth": False, "limit": False, "files": []},
        "truncated": False,
        "total": 0,
        "items": [],
    }


def _json(text: str | None) -> Any:
    try:
        return json.loads(text or "null")
    except ValueError:
        return None


def _stored_doc(scan: Scan) -> dict | None:
    """The scan's routes document, or None when route analysis did not run for it."""
    if (scan.kind or CODE_KIND) != CODE_KIND or scan.status != "done":
        return None
    doc = _json(scan.routes_json)  # a JSON list (the v1 default "[]") means "before M3"
    if not isinstance(doc, dict) or doc.get("status") not in DOC_STATUSES:
        return None
    return doc


def _summary(scan: Scan, doc: dict, routes: list[dict], apps: list[dict]) -> dict:
    stored = _json(scan.summary_json)
    summary = stored.get("routes") if isinstance(stored, dict) else None
    if isinstance(summary, dict) and isinstance(summary.get("status"), str):
        return summary
    return {
        "status": doc["status"],
        "reason": doc.get("reason"),
        "total": len(routes),
        "apps": len(apps),
    }


def _route_findings(s, scan_id: str) -> dict[str, list[dict]]:
    """Route id -> its linked findings (≤ 10 each, severity order then id), from one query."""
    rows = s.execute(
        select(
            Finding.id,
            Finding.rule_id,
            Finding.title,
            Finding.severity,
            Finding.status,
            Finding.evidence_json,
        )
        .where(
            Finding.scan_id == scan_id,
            or_(Finding.source_tool == "analyzer", Finding.evidence_json.like(ROUTE_IDS_LIKE)),
        )
        .order_by(SEVERITY_RANK, Finding.id)
    ).all()
    index: dict[str, list[dict]] = {}
    for fid, rule_id, title, severity, status, evidence_json in rows:
        evidence = _json(evidence_json)
        route_ids = evidence.get("route_ids") if isinstance(evidence, dict) else None
        if not isinstance(route_ids, list):
            continue
        item = {
            "id": fid,
            "rule_id": rule_id,
            "title": title,
            "severity": severity,
            "status": status,
        }
        for rid in dict.fromkeys(r for r in route_ids if isinstance(r, str)):
            linked = index.setdefault(rid, [])
            if len(linked) < FINDINGS_PER_ROUTE:
                linked.append(item)
    return index


def _state(route: dict, key: str) -> dict:
    value = route.get(key)
    return value if isinstance(value, dict) else {"state": "unknown", "evidence": []}


def _route_flags(route: dict, linked: list[dict]) -> set[str]:
    flags = route.get("flags") if isinstance(route.get("flags"), dict) else {}
    classes = set(flags.get("classes") or ())
    auth = _state(route, "auth").get("state")
    out: set[str] = set()
    if auth == "none":
        out.add("unauthenticated")
    if auth == "unknown":
        out.add("unknown")
    if _state(route, "rate_limit").get("state") == "none" and classes & set(RATE_CLASSES):
        out.add("no_rate_limit")
    if classes & set(SENSITIVE_CLASSES):
        out.add("sensitive")
    if flags.get("mutating"):
        out.add("mutating")
    out.update(cls for cls in ("admin", "debug") if cls in classes)
    if linked:
        out.add("has_findings")
    return out


def _route_out(route: dict, linked: list[dict]) -> dict:
    flags = route.get("flags") if isinstance(route.get("flags"), dict) else {}
    return {
        **{k: v for k, v in route.items() if k not in ("flags", "finding_rules")},
        "auth": _state(route, "auth"),
        "rate_limit": _state(route, "rate_limit"),
        "csrf": _state(route, "csrf"),
        "mutating": bool(flags.get("mutating")),
        "classes": list(flags.get("classes") or ()),
        "login_handler": bool(flags.get("login_handler")),
        "test_code": bool(flags.get("test_code")),
        "findings": linked,
    }


def _matches(route: dict, needle: str) -> bool:
    fields = (route.get("path"), route.get("handler"), route.get("file"))
    return any(isinstance(v, str) and needle in v.casefold() for v in fields)


def _routes_page(
    sf,
    scan_id: str,
    *,
    offset: int,
    limit: int,
    framework: str | None,
    app: str | None,
    flag: str | None,
    q: str | None,
) -> dict:
    with sf() as s:
        scan = s.get(Scan, scan_id)
        if scan is None:
            raise _not_found(scan_id)
        if scan.status in PENDING_STATUSES and (scan.kind or CODE_KIND) == CODE_KIND:
            return _empty("pending")
        doc = _stored_doc(scan)
        if doc is None:
            return _empty("not_run")
        routes = [r for r in doc.get("routes") or () if isinstance(r, dict)]
        apps = [a for a in doc.get("apps") or () if isinstance(a, dict)]
        findings = _route_findings(s, scan_id)
        summary = _summary(scan, doc, routes, apps)
    needle = q.casefold() if q else None
    kept: list[dict] = []
    for route in routes:
        linked = findings.get(route.get("id"), []) if isinstance(route.get("id"), str) else []
        if framework is not None and route.get("framework") != framework:
            continue
        if app is not None and route.get("app_id") != app:
            continue
        if flag is not None and flag not in _route_flags(route, linked):
            continue
        if needle is not None and not _matches(route, needle):
            continue
        kept.append(_route_out(route, linked))
    edge = doc.get("edge")
    return {
        "status": doc["status"],
        "reason": doc.get("reason"),
        "summary": summary,
        "apps": apps,
        "unsupported": [u for u in doc.get("unsupported") or () if isinstance(u, dict)],
        "edge": edge if isinstance(edge, dict) else {},
        "truncated": bool(doc.get("truncated")),
        "total": len(kept),
        "items": kept[offset : offset + limit],
    }


@router.get("/{scan_id}/routes", response_model=RoutesPageOut)
async def scan_routes(
    scan_id: str,
    sf: SessionFactoryDep,
    offset: Annotated[int, Query(ge=0)] = 0,
    limit: Annotated[int, Query(ge=1, le=500)] = 200,
    framework: RouteFramework | None = None,
    app: Annotated[str | None, Query(pattern=r"^ap_[0-9a-f]{8}$")] = None,
    flag: RouteFlag | None = None,
    q: Annotated[str | None, Query(max_length=200)] = None,
) -> dict:
    return await asyncio.to_thread(
        _routes_page,
        sf,
        scan_id,
        offset=offset,
        limit=limit,
        framework=framework,
        app=app,
        flag=flag,
        q=q,
    )
