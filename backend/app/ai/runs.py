"""``ai_runs`` / ``ai_calls`` lifecycle: create, start, update, finish, record calls, sweep."""

import json
from collections.abc import Mapping, Sequence
from typing import Literal

from sqlalchemy import select, update
from sqlalchemy.orm import Session, sessionmaker

from app.ai.budget import Speeds
from app.ai.client import ChatResult
from app.config import Settings
from app.db.models import AiCall, AiRun, utcnow

ACTIVE_STATES = ("queued", "running")
TERMINAL_STATES = ("done", "skipped", "degraded", "cancelled")
FAILURE_LIMIT = 3
PROMPT_TEXT_MAX = 49_152
RESPONSE_TEXT_MAX = 16_384
TRUNCATED = "\n…[truncated]"

_COUNT_KEYS = ("planned", "done", "carried", "ungrounded", "failed", "not_reached")


def empty_counts() -> dict:
    return {
        "triage": dict.fromkeys(_COUNT_KEYS, 0),
        "review": {**dict.fromkeys(_COUNT_KEYS, 0), "suggestions": 0},
    }


def create_run(
    sf: sessionmaker[Session],
    scan_id: str,
    *,
    trigger: Literal["scan", "rerun"],
    requested: Mapping[str, bool],
    budget_s: int,
    force: bool = False,
) -> int:
    with sf() as s:
        run = AiRun(
            scan_id=scan_id,
            trigger=trigger,
            status="queued",
            requested_json=json.dumps(dict(requested)),
            force=force,
            budget_s=budget_s,
            counts_json=json.dumps(empty_counts()),
        )
        s.add(run)
        s.commit()
        return run.id


def latest_run(s: Session, scan_id: str) -> AiRun | None:
    return s.scalars(
        select(AiRun).where(AiRun.scan_id == scan_id).order_by(AiRun.id.desc()).limit(1)
    ).first()


def active_run(s: Session, scan_id: str) -> AiRun | None:
    return s.scalars(
        select(AiRun)
        .where(AiRun.scan_id == scan_id, AiRun.status.in_(ACTIVE_STATES))
        .order_by(AiRun.id.desc())
        .limit(1)
    ).first()


def start_run(
    sf: sessionmaker[Session],
    run_id: int,
    *,
    model: str,
    digest: str | None,
    ollama_version: str | None,
    speeds: Speeds,
) -> bool:
    """Move a ``queued`` run to ``running``; ``False`` (and no write) when it is not queued."""
    with sf() as s:
        result = s.execute(
            update(AiRun)
            .where(AiRun.id == run_id, AiRun.status == "queued")
            .values(
                status="running",
                model=model,
                model_digest=digest,
                ollama_version=ollama_version,
                gen_tok_s=speeds.gen_tok_s,
                prefill_tok_s=speeds.prefill_tok_s,
                started_at=utcnow(),
            )
        )
        s.commit()
        return result.rowcount == 1


def is_terminal(sf: sessionmaker[Session], run_id: int) -> bool:
    """True when the run already ended (or is gone)."""
    with sf() as s:
        run = s.get(AiRun, run_id)
        return run is None or run.status in TERMINAL_STATES


def update_run(sf: sessionmaker[Session], run_id: int, **fields) -> None:
    """Set ``AiRun`` columns; ``counts=`` is stored as ``counts_json``."""
    if "counts" in fields:
        fields["counts_json"] = json.dumps(fields.pop("counts"))
    unknown = [key for key in fields if not hasattr(AiRun, key)]
    if unknown:
        raise ValueError(f"unknown ai_runs column: {unknown[0]}")
    with sf() as s:
        run = s.get(AiRun, run_id)
        if run is None:
            return
        for key, value in fields.items():
            setattr(run, key, value)
        s.commit()


def finish_run(
    sf: sessionmaker[Session],
    run_id: int,
    status: str,
    reason: str | None = None,
    *,
    error_text: str | None = None,
) -> bool:
    """End a run once; ``False`` (and no write) when it is already terminal or gone."""
    if status not in TERMINAL_STATES:
        raise ValueError(f"not a terminal ai run state: {status}")
    with sf() as s:
        values: dict = {"status": status, "reason": reason, "finished_at": utcnow()}
        if error_text is not None:
            values["error_text"] = error_text
        result = s.execute(
            update(AiRun)
            .where(AiRun.id == run_id, AiRun.status.in_(ACTIVE_STATES))
            .values(**values)
        )
        s.commit()
        return result.rowcount == 1


def _cut(text: str, limit: int) -> str:
    if len(text) <= limit:
        return text
    return text[: limit - len(TRUNCATED)] + TRUNCATED


def record_call(
    sf: sessionmaker[Session],
    *,
    run_id: int,
    scan_id: str,
    kind: str,
    attempt: int,
    finding_ids: Sequence[int],
    file: str | None,
    line_start: int | None,
    line_end: int | None,
    prompt: str,
    response: str,
    result: ChatResult | None,
    outcome: str,
) -> int:
    with sf() as s:
        call = AiCall(
            run_id=run_id,
            scan_id=scan_id,
            kind=kind,
            attempt=attempt,
            finding_ids_json=json.dumps(list(finding_ids)),
            file=file,
            line_start=line_start,
            line_end=line_end,
            prompt_text=_cut(prompt, PROMPT_TEXT_MAX),
            response_text=_cut(response, RESPONSE_TEXT_MAX),
            prompt_tokens=result.prompt_eval_count if result else None,
            eval_tokens=result.eval_count if result else None,
            duration_ms=round(result.duration_s * 1000) if result else None,
            done_reason=result.done_reason if result else None,
            outcome=outcome,
        )
        s.add(call)
        run = s.get(AiRun, run_id)
        if run is not None:
            if result is not None:
                run.tokens_prompt += result.prompt_eval_count or 0
                run.tokens_eval += result.eval_count or 0
            if outcome == "ok":
                run.calls_ok += 1
            else:
                run.calls_failed += 1
        s.commit()
        return call.id


def sweep_unfinished(sf: sessionmaker[Session], settings: Settings) -> int:
    """Startup hook: a run still queued or running belongs to a server that is gone."""
    with sf() as s:
        result = s.execute(
            update(AiRun)
            .where(AiRun.status.in_(ACTIVE_STATES))
            .values(status="degraded", reason="server_stopped", finished_at=utcnow())
        )
        s.commit()
        return result.rowcount


class FailureCounter:
    """Consecutive failed calls; any success resets it."""

    def __init__(self, limit: int = FAILURE_LIMIT) -> None:
        self.limit = limit
        self.consecutive = 0

    def ok(self) -> None:
        self.consecutive = 0

    def failed(self) -> bool:
        self.consecutive += 1
        return self.consecutive >= self.limit
