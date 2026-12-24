"""ORM rows -> plain dicts matching the contract JSON shapes (validated by the response models)."""

import json
from collections.abc import Callable, Mapping, Sequence

from sqlalchemy.orm import Session

from app.db.models import CODE_KIND, Finding, Scan, ScanEvent
from app.jobs import kinds


def _json(text: str | None, default):
    if not text:
        return default
    try:
        return json.loads(text)
    except ValueError:
        return default


FindingAiLoader = Callable[[Session, Sequence[int]], Mapping[int, dict]]
ScanAiLoader = Callable[[Session, Sequence[str]], Mapping[str, dict]]


def _no_finding_ai(s: Session, ids: Sequence[int]) -> Mapping[int, dict]:
    return {}


def _no_scan_ai(s: Session, ids: Sequence[str]) -> Mapping[str, dict]:
    return {}


_finding_ai_loader: FindingAiLoader = _no_finding_ai
_scan_ai_loader: ScanAiLoader = _no_scan_ai


def set_ai_loaders(
    *, findings: FindingAiLoader | None = None, scans: ScanAiLoader | None = None
) -> None:
    """M4 registers its loaders here; a None argument keeps the current loader."""
    global _finding_ai_loader, _scan_ai_loader
    if findings is not None:
        _finding_ai_loader = findings
    if scans is not None:
        _scan_ai_loader = scans


def reset_ai_loaders() -> None:
    global _finding_ai_loader, _scan_ai_loader
    _finding_ai_loader = _no_finding_ai
    _scan_ai_loader = _no_scan_ai


def finding_ai_for(s: Session, ids: Sequence[int]) -> dict[int, dict]:
    """One loader call per response, with every id on the page; none for an empty page."""
    return dict(_finding_ai_loader(s, ids)) if ids else {}


def scan_ai_for(s: Session, ids: Sequence[str]) -> dict[str, dict]:
    return dict(_scan_ai_loader(s, ids)) if ids else {}


def event_to_out(e: ScanEvent) -> dict:
    return {
        "ts": e.ts,
        "phase": e.phase,
        "level": e.level,
        "message": e.message,
        "progress_pct": e.progress_pct,
        "type": e.type,
        "finding_id": e.finding_id,
        "title": e.message if e.type == "finding" else None,
        "severity": e.severity,
        "file": e.file,
        "line": e.line,
    }


def scan_to_out(
    scan: Scan,
    display_name: str | None,
    events: list[ScanEvent],
    project_name: str | None = None,
    *,
    by_status: dict[str, int],
    ai: dict | None = None,
    waiting_for: dict | None = None,
) -> dict:
    """`by_status` (live counts) replaces the stored one, so triage edits show without a rescan.

    A non-code scan is named by its target's label (`display_name` is ignored) and carries its
    kind's public target and results block; a kind whose lane is not loaded shows its stored
    target and a null block.
    """
    stored = _json(scan.summary_json, {})
    if not isinstance(stored, dict):
        stored = {}
    summary = {**stored, "by_status": by_status} if stored else None
    kind = scan.kind or CODE_KIND
    target = None
    blocks: dict[str, dict | None] = {"network": None, "email": None}
    if kind != CODE_KIND:
        target = _json(scan.target_json, {})
        if not isinstance(target, dict):
            target = {}
        label = target.get("label")
        display_name = label if isinstance(label, str) else None
        spec = kinds.scan_kind(kind)
        if spec is not None:
            blocks[kind] = spec.result_shape(stored)
            target = spec.public_target(target)
    routes = stored.get("routes") if kind == CODE_KIND else None
    if not (isinstance(routes, dict) and isinstance(routes.get("status"), str)):
        routes = None  # M3: null for non-code scans and scans from before route analysis
    return {
        "id": scan.id,
        "upload_id": scan.upload_id,
        "display_name": display_name,
        "mode": scan.mode,
        "categories": _json(scan.categories_json, []),
        "status": scan.status,
        "phase": scan.phase,
        "progress_pct": scan.progress_pct,
        "created_at": scan.created_at,
        "started_at": scan.started_at,
        "finished_at": scan.finished_at,
        "error": scan.error_text,
        "summary": summary,
        "coverage": summary.get("coverage") if summary else None,
        "events": [event_to_out(e) for e in events],
        "project_id": scan.project_id,
        "project_name": project_name,
        "ai": ai,
        "waiting_for": waiting_for,
        # R49: false once the code is gone (swept, or never extracted): Re-run AI cannot read it.
        "code_available": scan.workspace_path is not None,
        "kind": kind,
        "target": target,
        **blocks,
        "routes": routes,
    }


def finding_to_out(f: Finding, ai: dict | None = None) -> dict:
    return {
        "id": f.id,
        "scan_id": f.scan_id,
        "category": f.category,
        "title": f.title,
        "severity": f.severity,
        "severity_static": f.severity_static,
        "severity_ai": f.severity_ai,
        "confidence": f.confidence,
        "cwe": f.cwe,
        "owasp": f.owasp,
        "file": f.file,
        "line_start": f.line_start,
        "line_end": f.line_end,
        "snippet": f.snippet,
        "context": _json(f.context_json, []),
        "evidence": _json(f.evidence_json, {}),
        "remediation": f.remediation,
        "source_tool": f.source_tool,
        "rule_id": f.rule_id,
        "ai_verdict": f.ai_verdict,
        "grounded": f.grounded,
        "status": f.status,
        "note": f.note,
        "status_changed_at": f.status_changed_at,
        "resolved_at": f.resolved_at,
        "ai": ai,
    }
