"""AI loaders for the serialisers (R18): ``FindingOut.ai`` and ``ScanOut.ai`` as plain dicts.

Registered by ``app.ai.plugin.register()`` through ``serializers.set_ai_loaders``. Each loader
is called once per response with every id on the page and returns only the ids that have an AI
block; a missing id serialises as ``ai: null``.
"""

import json
from collections.abc import Sequence

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.ai import job, prompts, runs
from app.db.models import AiRun, Finding, FindingAi, Scan, Setting

_CHUNK = 500
_PRE_HOOK_STATES = ("queued", "running")  # the static scan has not reached the hook yet


def _chunks(ids: Sequence, size: int = _CHUNK):
    for start in range(0, len(ids), size):
        yield list(ids[start : start + size])


def _json(text: str | None, default):
    if not text:
        return default
    try:
        value = json.loads(text)
    except ValueError:
        return default
    return value if isinstance(value, type(default)) else default


# -- findings ----------------------------------------------------------------------------------


def _stale(row: FindingAi, run_model: str | None, triage_v: str, review_v: str) -> bool:
    """Plan decision 9: an older prompt version, or the scan's newest run used another model."""
    if row.triage_prompt_version is not None and row.triage_prompt_version != triage_v:
        return True
    if row.review_prompt_version is not None and row.review_prompt_version != review_v:
        return True
    return run_model is not None and run_model != row.model


def _finding_ai(row: FindingAi, source_tool: str, run_model: str | None, versions) -> dict:
    change = None
    if row.severity_from is not None:
        change = {
            "from": row.severity_from,
            "to": row.severity_to,
            "reason": row.severity_reason or "",
        }
    return {
        "verdict": row.verdict,
        "confidence": row.confidence,
        "reason": row.verdict_reason,
        "explanation": row.explanation,
        "fix": row.fix,
        "severity_change": change,
        "grounding": row.grounding,
        "model": row.model,
        "model_digest": row.model_digest,
        "triage_prompt_version": row.triage_prompt_version,
        "review_prompt_version": row.review_prompt_version,
        "generated_at": row.generated_at,
        "carried_from_scan_id": row.carried_from_scan_id,
        "stale": _stale(row, run_model, *versions),
        "suggestion": source_tool == "ai",
    }


def finding_ai_loader(s: Session, ids: Sequence[int]) -> dict[int, dict]:
    """``FindingAiOut`` dicts for the ids that have a ``finding_ai`` row."""
    versions = (prompts.prompt_version("triage"), prompts.prompt_version("review"))
    newest_run = (
        select(func.max(AiRun.id))
        .where(AiRun.scan_id == FindingAi.scan_id)
        .correlate(FindingAi)
        .scalar_subquery()
    )
    out: dict[int, dict] = {}
    for chunk in _chunks(list(dict.fromkeys(ids))):
        rows = s.execute(
            select(FindingAi, Finding.source_tool, AiRun.model)
            .join(Finding, Finding.id == FindingAi.finding_id)
            .outerjoin(AiRun, AiRun.id == newest_run)
            .where(FindingAi.finding_id.in_(chunk))
        ).all()
        for row, source_tool, run_model in rows:
            out[row.finding_id] = _finding_ai(row, source_tool, run_model, versions)
    return out


# -- scans -------------------------------------------------------------------------------------


def _requested(raw: str | None) -> dict[str, bool]:
    value = _json(raw, {})
    return {"triage": value.get("triage") is True, "review": value.get("review") is True}


def _counts(raw: str | None) -> dict:
    counts = runs.empty_counts()
    stored = _json(raw, {})
    for kind, keys in counts.items():
        given = stored.get(kind)
        if not isinstance(given, dict):
            continue
        for key in keys:
            value = given.get(key)
            if isinstance(value, int) and not isinstance(value, bool):
                keys[key] = value
    return counts


def _run_block(run: AiRun) -> dict:
    requested = _requested(run.requested_json)
    counts = _counts(run.counts_json)
    primary = counts["triage" if requested["triage"] or not requested["review"] else "review"]
    terminal = run.status in runs.TERMINAL_STATES
    return {
        "state": run.status,
        "done_count": primary["done"] + primary["carried"],
        "total": primary["planned"],
        "eta_s": None if terminal else run.eta_s,
        "reason": run.reason,
        "run_id": run.id,
        "trigger": run.trigger,
        "phase": run.phase,
        "model": run.model,
        "requested": requested,
        "triage": counts["triage"],
        "review": counts["review"],
        "budget_s": run.budget_s,
        "used_s": round(run.used_s or 0.0),
        "gen_tok_s": run.gen_tok_s,
        "started_at": run.started_at,
        "finished_at": run.finished_at,
    }


def _hook_status(scan: Scan) -> str | None:
    hooks = _json(scan.diagnostics_json, {}).get("hooks")
    record = hooks.get("ai") if isinstance(hooks, dict) else None
    status = record.get("status") if isinstance(record, dict) else None
    return status if isinstance(status, str) else None


def _pending_state(scan: Scan) -> tuple[str, str | None] | None:
    """Plan decision 11 / R40: the block of a scan that requested AI but has no run row."""
    if scan.status in _PRE_HOOK_STATES:
        return "queued", None
    if scan.status != "done":
        return None
    status = _hook_status(scan)
    if status is None or status == "ok":
        return "queued", None  # the hook has not finished yet (or its row is not visible yet)
    return "skipped", "not_started"


def _stored_budget_s(s: Session) -> int:
    row = s.get(Setting, "ai_time_budget_min")
    values: dict[str, object] = {}
    if row is not None:
        try:
            values["ai_time_budget_min"] = json.loads(row.value_json)
        except ValueError:
            pass
    return job._budget_s(values)


def _no_run_block(requested: dict[str, bool], state: str, reason: str | None, budget_s: int):
    counts = runs.empty_counts()
    return {
        "state": state,
        "done_count": 0,
        "total": 0,
        "eta_s": None,
        "reason": reason,
        "run_id": None,
        "trigger": None,
        "phase": None,
        "model": None,
        "requested": requested,
        "triage": counts["triage"],
        "review": counts["review"],
        "budget_s": budget_s,
        "used_s": 0,
        "gen_tok_s": None,
        "started_at": None,
        "finished_at": None,
    }


def scan_ai_loader(s: Session, ids: Sequence[str]) -> dict[str, dict]:
    """``ScanAiOut`` dicts: the newest run per scan, or the pre-run state (R40)."""
    out: dict[str, dict] = {}
    budget_s: int | None = None
    for chunk in _chunks(list(dict.fromkeys(ids))):
        newest = select(func.max(AiRun.id)).where(AiRun.scan_id.in_(chunk)).group_by(AiRun.scan_id)
        for run in s.scalars(select(AiRun).where(AiRun.id.in_(newest))):
            out[run.scan_id] = _run_block(run)
        rest = [scan_id for scan_id in chunk if scan_id not in out]
        if not rest:
            continue
        for scan in s.scalars(select(Scan).where(Scan.id.in_(rest))):
            requested = _requested(scan.ai_options_json)
            if not any(requested.values()):
                continue
            pending = _pending_state(scan)
            if pending is None:
                continue
            if budget_s is None:
                budget_s = _stored_budget_s(s)
            out[scan.id] = _no_run_block(requested, *pending, budget_s)
    return out
