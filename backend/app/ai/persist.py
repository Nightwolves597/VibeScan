"""Writing AI results: the severity rule, ``finding_ai`` upserts, carry-forward, suggestions."""

import json
from collections.abc import Sequence
from typing import Literal

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.ai import carry
from app.ai.grounding import GroundedExtra
from app.ai.schemas import ReviewFinding, ReviewNote, TriageItem
from app.db.models import AiRun, Finding, FindingAi, Scan, utcnow
from app.findings.categories import CATEGORY_META
from app.findings.schema import FindingDraft
from app.findings.statuses import CARRY_STATUSES

SEVERITY_ORDER = ("critical", "high", "medium", "low", "info")
SUGGESTIONS_MAX = 5
CONTEXT_RADIUS = 10
CONTEXT_LINE_MAX = 400
_CHUNK = 500
# R45/R46: statuses copied onto rows the AI job inserts are the ones static rows carry; neither
# `confirmed` nor `fixed` is (the row starts `open`).
STATUS_CARRY = CARRY_STATUSES


def _rank(severity: str) -> int:
    return SEVERITY_ORDER.index(severity)


def lowered(static: str) -> str | None:
    """One step down for critical/high/medium; ``None`` for low, info and anything unknown."""
    return {"critical": "high", "high": "medium", "medium": "low"}.get(static)


def apply_severity(f: Finding, change: Literal["keep", "lower_one"]) -> tuple[str, str] | None:
    """Set ``severity``/``severity_ai`` from ``severity_static``; never cumulative, never raised."""
    if f.severity_static is None:
        f.severity_static = f.severity
    static = f.severity_static
    new = lowered(static) if change == "lower_one" else None
    final = new or static
    assert _rank(final) - _rank(static) in (0, 1), "AI may lower severity by one step at most"
    f.severity = final
    f.severity_ai = new
    return (static, new) if new else None


def _row(s: Session, f: Finding, *, run_id: int | None, model: str, digest: str) -> FindingAi:
    row = s.get(FindingAi, f.id)
    if row is None:
        row = FindingAi(finding_id=f.id, scan_id=f.scan_id, grounding="grounded")
        s.add(row)
    row.run_id = run_id
    row.model = model
    row.model_digest = digest
    row.generated_at = utcnow()
    return row


def _set_severity(f: Finding, row: FindingAi, change: Literal["keep", "lower_one"], reason: str):
    moved = apply_severity(f, change)
    if moved is None:
        row.severity_from = row.severity_to = row.severity_reason = None
    else:
        row.severity_from, row.severity_to = moved
        row.severity_reason = reason


def upsert_triage(
    s: Session,
    f: Finding,
    *,
    run_id: int | None,
    model: str,
    digest: str,
    item: TriageItem,
    input_sha: str,
    version: str,
    carried_from: str | None = None,
) -> FindingAi:
    row = _row(s, f, run_id=run_id, model=model, digest=digest)
    row.grounding = "grounded"
    row.verdict = item.verdict
    row.confidence = item.confidence
    row.verdict_reason = item.reason
    row.triage_prompt_version = version
    row.triage_input_sha = input_sha
    row.carried_from_scan_id = carried_from
    _set_severity(f, row, item.severity_change, item.severity_reason)
    f.ai_verdict = item.verdict
    f.grounded = True
    return row


def upsert_review(
    s: Session,
    f: Finding,
    *,
    run_id: int | None,
    model: str,
    digest: str,
    note: ReviewNote,
    input_sha: str,
    version: str,
    carried_from: str | None = None,
) -> FindingAi:
    row = _row(s, f, run_id=run_id, model=model, digest=digest)
    row.grounding = "grounded"
    row.explanation = note.explanation
    row.fix = note.fix
    row.review_prompt_version = version
    row.review_input_sha = input_sha
    row.carried_from_scan_id = carried_from
    f.grounded = True
    return row


def _previous_scan_id(s: Session, scan_id: str) -> str | None:
    """The project's latest ``done`` scan that finished before this one.

    Right after a scan this is the scan carry-forward compared against. For an AI re-run of an
    older scan it is still that scan's predecessor, never a newer scan of the same project.
    A scan without ``finished_at`` (not done yet) takes the latest done scan.
    """
    scan = s.get(Scan, scan_id)
    if scan is None or scan.project_id is None:
        return None
    query = select(Scan.id).where(
        Scan.project_id == scan.project_id, Scan.status == "done", Scan.id != scan_id
    )
    if scan.finished_at is not None:
        query = query.where(Scan.finished_at.is_not(None), Scan.finished_at < scan.finished_at)
    return s.scalars(
        query.order_by(
            Scan.finished_at.desc().nulls_last(), Scan.created_at.desc(), Scan.id.desc()
        ).limit(1)
    ).first()


def carry_status(s: Session, scan_id: str, inserted_ids: Sequence[int]) -> int:
    """R45: give rows this AI job just inserted the triage status of their previous-scan match.

    Carry-forward ran before these rows existed. Only ``STATUS_CARRY`` is copied (never
    ``fixed``), only onto the given ids, and only from a match with the same tool and rule. The
    caller commits; returns how many rows took a status.
    """
    if not inserted_ids:
        return 0
    previous_id = _previous_scan_id(s, scan_id)
    if previous_id is None:
        return 0
    ids = set(inserted_ids)
    fresh = list(s.scalars(select(Finding).where(Finding.id.in_(ids))))
    tools = {row.source_tool for row in fresh}
    new_rows = list(
        s.scalars(select(Finding).where(Finding.scan_id == scan_id, Finding.source_tool.in_(tools)))
    )
    old_rows = list(
        s.scalars(
            select(Finding).where(Finding.scan_id == previous_id, Finding.source_tool.in_(tools))
        )
    )
    old_by_id = {row.id: row for row in old_rows}
    carried = 0
    for new_id, old_id in carry.previous_match_map(old_rows, new_rows).items():
        old = old_by_id.get(old_id)
        row = s.get(Finding, new_id) if new_id in ids else None
        if (
            row is None
            or old is None
            or row.status != "open"
            or old.status not in STATUS_CARRY
            or (old.source_tool, old.rule_id) != (row.source_tool, row.rule_id)
        ):
            continue
        row.status = old.status
        row.status_changed_at = old.status_changed_at
        carried += 1
    return carried


def previous_ai(s: Session, scan_id: str) -> dict[int, FindingAi]:
    """New finding id -> ``FindingAi`` of its match in the project's previous ``done`` scan."""
    previous_id = _previous_scan_id(s, scan_id)
    if previous_id is None:
        return {}
    old_rows = list(s.scalars(select(Finding).where(Finding.scan_id == previous_id)))
    new_rows = list(s.scalars(select(Finding).where(Finding.scan_id == scan_id)))
    matches = carry.previous_match_map(old_rows, new_rows)
    old_ids = sorted(set(matches.values()))
    ai_by_old: dict[int, FindingAi] = {}
    for i in range(0, len(old_ids), _CHUNK):
        for row in s.scalars(
            select(FindingAi).where(FindingAi.finding_id.in_(old_ids[i : i + _CHUNK]))
        ):
            ai_by_old[row.finding_id] = row
    return {new: ai_by_old[old] for new, old in matches.items() if old in ai_by_old}


def carry_triage(
    s: Session,
    f: Finding,
    prev: FindingAi,
    *,
    run_id: int | None,
    digest: str,
    input_sha: str,
    version: str,
) -> bool:
    """Copy an earlier triage result when digest, prompt version and input all match."""
    if (
        prev.model_digest != digest
        or prev.triage_prompt_version != version
        or prev.triage_input_sha != input_sha
        or prev.verdict is None
    ):
        return False
    row = _row(s, f, run_id=run_id, model=prev.model, digest=digest)
    row.grounding = prev.grounding
    row.verdict = prev.verdict
    row.confidence = prev.confidence
    row.verdict_reason = prev.verdict_reason
    row.triage_prompt_version = version
    row.triage_input_sha = input_sha
    row.carried_from_scan_id = prev.scan_id
    row.generated_at = prev.generated_at
    _set_severity(f, row, "lower_one" if prev.severity_to else "keep", prev.severity_reason or "")
    f.ai_verdict = prev.verdict
    f.grounded = True
    return True


def carry_review(
    s: Session,
    f: Finding,
    prev: FindingAi,
    *,
    run_id: int | None,
    digest: str,
    input_sha: str,
    version: str,
) -> bool:
    """Copy an earlier review note when digest, prompt version and input all match."""
    if (
        prev.model_digest != digest
        or prev.review_prompt_version != version
        or prev.review_input_sha != input_sha
        or prev.explanation is None
    ):
        return False
    row = _row(s, f, run_id=run_id, model=prev.model, digest=digest)
    row.grounding = prev.grounding
    row.explanation = prev.explanation
    row.fix = prev.fix
    row.review_prompt_version = version
    row.review_input_sha = input_sha
    row.carried_from_scan_id = prev.scan_id
    row.generated_at = prev.generated_at
    # Review never moves severity; re-apply the rule to what this finding's triage already did.
    _set_severity(f, row, "lower_one" if row.severity_to else "keep", row.severity_reason or "")
    f.grounded = True
    return True


def delete_open_suggestions(s: Session, scan_id: str) -> int:
    """Remove the AI's own suggestion rows that nobody triaged (R24); the caller commits."""
    rows = list(
        s.scalars(
            select(Finding).where(
                Finding.scan_id == scan_id, Finding.source_tool == "ai", Finding.status == "open"
            )
        )
    )
    for row in rows:
        s.delete(row)
    s.flush()
    return len(rows)


def suggestion_draft(
    extra: ReviewFinding,
    g: GroundedExtra,
    *,
    file: str,
    lines: Sequence[str],
    first_line: int,
    model: str,
) -> FindingDraft:
    meta = CATEGORY_META[extra.category]
    start = max(first_line, g.line_start - CONTEXT_RADIUS)
    end = min(first_line + len(lines) - 1, g.line_end + CONTEXT_RADIUS)
    context = [line[:CONTEXT_LINE_MAX] for line in lines[start - first_line : end - first_line + 1]]
    return FindingDraft(
        category=extra.category,
        title=extra.title,
        severity=extra.severity,
        confidence="low",
        cwe=extra.cwe,
        owasp=meta["owasp"],
        file=file,
        line_start=g.line_start,
        line_end=g.line_end,
        snippet=g.snippet,
        context=context,
        evidence={"tool": "ai", "model": model, "grounding": g.grounding},
        remediation=meta["description"],
        source_tool="ai",
        rule_id=f"vibescan.ai.{extra.category}",
        severity_static=None,
    )


def ai_stats(s: Session, run: AiRun) -> dict:
    """The ``summary.ai`` block handed to ``ctx.rescore``."""
    counts = json.loads(run.counts_json or "{}")
    triage, review = counts.get("triage", {}), counts.get("review", {})
    lowered_n = len(
        s.scalars(
            select(FindingAi.finding_id).where(
                FindingAi.scan_id == run.scan_id, FindingAi.severity_to.is_not(None)
            )
        ).all()
    )
    return {
        "status": run.status,
        "reason": run.reason,
        "model": run.model,
        "triage_done": triage.get("done", 0) + triage.get("carried", 0),
        "review_done": review.get("done", 0) + review.get("carried", 0),
        "suggestions": review.get("suggestions", 0),
        "severity_lowered": lowered_n,
        "not_reached": triage.get("not_reached", 0) + review.get("not_reached", 0),
    }
