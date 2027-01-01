"""One unit of AI work: a triage batch or a review window, with retry, grounding and counts.

``run_triage_unit`` / ``run_review_unit`` each make one model call (plus at most one immediate
half-size retry, and one retry with a 1.5x output cap for a single item cut by ``length``),
record it in ``ai_calls``, ground every answer, write what survives and return the work that has
to go back on the queue. Every database touch runs in ``asyncio.to_thread``.
"""

from __future__ import annotations

import asyncio
import math
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, replace
from typing import Literal

from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from app.ai import chunking, grounding, persist, prompts
from app.ai.budget import (
    Budget,
    Speeds,
    boosted,
    ema,
    est_s,
    for_model,
    measured_speeds,
    review_num_predict,
    triage_num_predict,
)
from app.ai.chunking import ReviewUnit, TriageBatch, estimate_tokens
from app.ai.client import AiCallError, AiCancelled, ChatResult, OllamaClient, build_chat_body
from app.ai.grounding import GroundedExtra
from app.ai.prompts import CodeBlock, Rendered, ReviewRef, TriageRef
from app.ai.runs import FailureCounter, record_call
from app.ai.schemas import (
    EXTRAS_PER_CALL,
    OutputInvalid,
    ReviewFinding,
    ReviewNote,
    ReviewOut,
    TriageItem,
    TriageOut,
    parse_review,
    parse_triage,
    review_grammar,
    salvage_review,
    salvage_triage,
    triage_grammar,
)
from app.db.models import Finding, FindingAi
from app.findings.schema import FindingDraft
from app.findings.store import PersistResult
from app.jobs.cancel import CancelToken
from app.jobs.events import ScanEvents

CALL_LIMIT_S = 240.0
SYSTEM_TOKENS = 350
RETRY_WINDOW = 60
HARD_STOP_SLACK_S = 0.05  # asyncio may fire a timeout up to one clock tick early
PHASES = {"triage": "ai_triage", "review": "ai_review"}

_WHY = {
    "timeout": "it took too long",
    "length": "the answer was too long",
    "invalid_json": "the answer was not usable",
    "schema_error": "the answer was not usable",
    "tool_calls": "the model asked to use a tool",
    "http_error": "the AI app reported an error",
    "context_too_small": "the model's context length is too small; set it to 8192 in your AI app",
    "needs_key": "the AI app asks for an API key",
    "connect_error": "the connection to the AI app dropped",
}

Kind = Literal["triage", "review"]


class BudgetStop(Exception):
    """A call was cut by the hard stop (budget + 60 s); the run ends ``done / budget_exhausted``.

    The findings of the unit in flight are already counted ``not_reached`` when this is raised.
    """


class RepeatedFailures(Exception):
    """Three calls in a row failed; the run ends ``degraded / repeated_failures``."""


# Raised out of a unit: the run ends. When the half-size retry raises one of these, the other half
# is counted ``not_reached`` here, because it is never handed back to the caller's queue.
_RUN_ENDING = (BudgetStop, RepeatedFailures, AiCancelled)


@dataclass
class PassContext:
    sf: sessionmaker[Session]
    scan_id: str
    run_id: int
    client: OllamaClient
    model: str
    digest: str
    num_thread: int
    force_cpu: bool
    cancel: CancelToken
    budget: Budget
    speeds: Speeds
    counts: dict
    failures: FailureCounter
    events: ScanEvents
    source_for: Callable[[str], list[str] | None]
    file_info: Callable[[str], tuple[str | None, list[str]]]
    categories: list[str]
    persist: Callable[[list[FindingDraft]], PersistResult]
    new_nonce: Callable[[], str] = prompts.new_nonce
    suggestions_left: int = 5
    lowered: int = 0
    extra_events: int = 10
    chars_per_token: float = chunking.CHARS_PER_TOKEN


Requeue = list[tuple[TriageBatch | ReviewUnit, int]]


# --- snapshots read before the call ---------------------------------------------------------


@dataclass(frozen=True)
class _Row:
    id: int
    title: str
    tool: str
    rule_id: str
    cwe: str | None
    severity: str  # the scanner's value
    line_start: int | None
    line_end: int | None


def _snapshot(f: Finding) -> _Row:
    ls = f.line_start
    le = max(ls, f.line_end or ls) if ls is not None else None
    return _Row(
        id=f.id,
        title=f.title,
        tool=f.source_tool,
        rule_id=f.rule_id,
        cwe=f.cwe,
        severity=f.severity_static or f.severity,
        line_start=ls,
        line_end=le,
    )


def _rows_by_id(sf: sessionmaker[Session], ids: Sequence[int]) -> dict[int, _Row]:
    with sf() as s:
        return {f.id: _snapshot(f) for f in s.scalars(select(Finding).where(Finding.id.in_(ids)))}


def _triage_ref(ref: int, row: _Row) -> TriageRef:
    ls = row.line_start or 1
    return TriageRef(
        ref, row.tool, row.rule_id, row.cwe, row.severity, row.title, ls, row.line_end or ls
    )


def _review_ref(ref: int, row: _Row) -> ReviewRef:
    ls = row.line_start or 1
    return ReviewRef(ref, row.title, row.rule_id, row.cwe, ls, row.line_end or ls)


def _estimate(pc: PassContext, rendered: Rendered, num_predict: int) -> float:
    tokens = estimate_tokens(rendered.user, pc.chars_per_token) + SYSTEM_TOKENS
    return est_s(tokens, num_predict, pc.speeds)


@dataclass(frozen=True)
class _Prepared:
    rendered: Rendered
    body: dict
    estimate: float
    rows: dict[int, _Row]  # finding id -> snapshot


# --- triage batches -------------------------------------------------------------------------


def window_lines(blocks: Sequence[CodeBlock], window: tuple[int, int]) -> dict[int, str]:
    """Line number -> text for ``window``, taken from a batch's merged code blocks."""
    out: dict[int, str] = {}
    for block in blocks:
        for i, text in enumerate(block.lines, start=block.first_line):
            if window[0] <= i <= window[1]:
                out[i] = text
    return out


def window_block(blocks: Sequence[CodeBlock], window: tuple[int, int]) -> CodeBlock:
    """The code one finding was shown (its own window), the input of its triage sha."""
    lines = window_lines(blocks, window)
    return CodeBlock(window[0], tuple(lines[i] for i in range(window[0], window[1] + 1)))


def sub_batch(batch: TriageBatch, refs: Sequence[int]) -> TriageBatch:
    """A new batch of the given refs of ``batch``, renumbered 1..k, blocks re-merged."""
    new_refs = {i: batch.refs[r] for i, r in enumerate(refs, start=1)}
    windows = {i: batch.windows[r] for i, r in enumerate(refs, start=1)}
    parts = [(w, window_lines(batch.blocks, w)) for w in windows.values()]
    return TriageBatch(
        file=batch.file,
        finding_ids=tuple(new_refs.values()),
        windows=windows,
        refs=new_refs,
        blocks=chunking._merge_blocks(parts),
        priority=batch.priority,
    )


def _prepare_triage(
    pc: PassContext, batch: TriageBatch, *, boost: bool = False
) -> tuple[TriageBatch, _Prepared] | None:
    rows = _rows_by_id(pc.sf, batch.finding_ids)
    present = [ref for ref, fid in batch.refs.items() if fid in rows]
    if not present:
        return None
    if len(present) < len(batch.refs):
        batch = sub_batch(batch, present)
    language, hints = pc.file_info(batch.file)
    rendered = prompts.render_triage(
        path=batch.file,
        language=language,
        hints=hints,
        refs=[_triage_ref(ref, rows[fid]) for ref, fid in batch.refs.items()],
        blocks=batch.blocks,
        nonce=pc.new_nonce(),
    )
    num_predict = triage_num_predict(len(batch.refs))
    if boost:
        num_predict = boosted(num_predict)
    body = _body(pc, rendered, triage_grammar(len(batch.refs)), num_predict)
    return batch, _Prepared(rendered, body, _estimate(pc, rendered, num_predict), rows)


def triage_estimate(pc: PassContext, batch: TriageBatch) -> float:
    """Seconds this batch is expected to take (reads the database: call it from a thread)."""
    prepared = _prepare_triage(pc, batch)
    return prepared[1].estimate if prepared else 0.0


def _write_triage(
    pc: PassContext, batch: TriageBatch, items: Sequence[TriageItem], rows: dict[int, _Row]
) -> list[tuple[str, str, str, str]]:
    version = prompts.prompt_version("triage")
    lowered: list[tuple[str, str, str, str]] = []
    with pc.sf() as s:
        for item in items:
            fid = batch.refs[item.ref]
            f = s.get(Finding, fid)
            if f is None:
                continue
            block = window_block(batch.blocks, batch.windows[item.ref])
            sha = prompts.triage_input_sha(_triage_ref(item.ref, rows[fid]), batch.file, block)
            row = persist.upsert_triage(
                s,
                f,
                run_id=pc.run_id,
                model=pc.model,
                digest=pc.digest,
                item=item,
                input_sha=sha,
                version=version,
            )
            if row.severity_from and row.severity_to:
                lowered.append((f.title, row.severity_from, row.severity_to, item.severity_reason))
        s.commit()
    return lowered


async def run_triage_unit(
    pc: PassContext, batch: TriageBatch, *, attempt: int = 1, boost: bool = False
) -> Requeue:
    prepared = await asyncio.to_thread(_prepare_triage, pc, batch, boost=boost)
    if prepared is None:
        return []
    batch, prep = prepared
    n = len(batch.refs)
    starts, ends = zip(*batch.windows.values(), strict=True)
    reply = await _call(
        pc,
        prep,
        kind="triage",
        attempt=attempt,
        finding_ids=batch.finding_ids,
        file=batch.file,
        lines=(min(starts), max(ends)),
        parse=lambda content: parse_triage(content, refs=batch.refs.keys()),
        salvage=lambda content: salvage_triage(content, refs=batch.refs.keys()),
    )
    counts = pc.counts["triage"]
    # A cut reply with complete items counts them; its missing refs go back on the queue below.
    salvaged = reply.outcome == "length" and reply.parsed is not None
    if not salvaged and reply.outcome == "length" and n == 1 and not boost:
        # Halving cannot shrink one item: give it more room once before it counts as failed.
        return await run_triage_unit(pc, batch, attempt=attempt + 1, boost=True)
    if not salvaged and reply.outcome in ("timeout", "length") and attempt == 1:
        refs = list(batch.refs)
        half = math.ceil(n / 2)
        rest = refs[half:]
        try:
            requeue = await run_triage_unit(pc, sub_batch(batch, refs[:half]), attempt=2)
        except _RUN_ENDING:
            counts["not_reached"] += len(rest)  # the rest never reaches the queue
            raise
        if rest:
            requeue.append((sub_batch(batch, rest), 1))
        return requeue
    if reply.outcome != "ok" and not salvaged:
        await _fail(pc, "triage", n, reply.outcome, f"{_findings(n)} in {batch.file}")
        return []
    assert isinstance(reply.parsed, TriageOut) and reply.result is not None
    _learn(pc, reply.result, prep.estimate)
    windows = list(batch.windows.values())
    keep: list[TriageItem] = []
    for item in reply.parsed.items:
        if grounding.ground_triage(
            item, window=batch.windows[item.ref], windows=windows, path=batch.file
        ):
            keep.append(item)
        else:
            counts["ungrounded"] += 1
    lowered = await asyncio.to_thread(_write_triage, pc, batch, keep, prep.rows)
    counts["done"] += len(keep)
    answered = {item.ref for item in reply.parsed.items}
    skipped = [ref for ref in batch.refs if ref not in answered]
    requeue: Requeue = []
    if skipped and (attempt == 1 or salvaged):  # a salvage answered at least one ref
        requeue.append((sub_batch(batch, skipped), 2))
    else:
        counts["not_reached"] += len(skipped)
    await _event(pc, "triage", f"Checked {_findings(n)} in {batch.file}")
    for title, old, new, reason in lowered:
        pc.lowered += 1
        message = f"AI lowered '{title}' from {old.capitalize()} to {new.capitalize()}: {reason}"
        await _event(pc, "triage", message, extra=True)
    return requeue


# --- review windows -------------------------------------------------------------------------


@dataclass(frozen=True)
class _ReviewPrep:
    unit: ReviewUnit
    prep: _Prepared
    block: CodeBlock
    file_rows: tuple[_Row, ...]  # every finding of the file, static or suggestion
    extras_allowed: int


def _extras_allowed(pc: PassContext, unit: ReviewUnit) -> int:
    if not unit.extras:
        return 0
    return max(0, min(for_model(EXTRAS_PER_CALL, pc.model), pc.suggestions_left))


def _prepare_review(
    pc: PassContext, unit: ReviewUnit, *, boost: bool = False
) -> _ReviewPrep | None:
    lines = pc.source_for(unit.file)
    if not lines:
        return None
    first = max(1, unit.first_line)
    last = min(len(lines), unit.last_line)
    if first > last:
        return None
    block = CodeBlock(first, tuple(lines[first - 1 : last]))
    with pc.sf() as s:
        file_rows = tuple(
            _snapshot(f)
            for f in s.scalars(
                select(Finding)
                .where(Finding.scan_id == pc.scan_id, Finding.file == unit.file)
                .order_by(Finding.line_start, Finding.id)
            )
        )
    rows = {r.id: r for r in file_rows if r.id in unit.finding_ids}
    present = tuple(fid for fid in unit.finding_ids if fid in rows)
    if len(present) < len(unit.finding_ids):
        if not present and not unit.marker:
            return None
        unit = replace(unit, finding_ids=present)
    language, hints = pc.file_info(unit.file)
    already = [
        (r.rule_id, r.line_start, r.line_end)
        for r in file_rows
        if r.line_start is not None
        and r.line_end is not None
        and grounding.overlaps((r.line_start, r.line_end), (first, last))
    ]
    extras = _extras_allowed(pc, unit)
    rendered = prompts.render_review(
        path=unit.file,
        language=language,
        hints=hints,
        categories=pc.categories,
        refs=[_review_ref(i, rows[fid]) for i, fid in enumerate(unit.finding_ids, start=1)],
        already=already,
        block=block,
        extras=extras > 0,
        nonce=pc.new_nonce(),
    )
    num_predict = review_num_predict(len(unit.finding_ids), extras)
    if boost:
        num_predict = boosted(num_predict)
    body = _body(pc, rendered, review_grammar(len(unit.finding_ids), extras), num_predict)
    prep = _Prepared(rendered, body, _estimate(pc, rendered, num_predict), rows)
    return _ReviewPrep(unit, prep, block, file_rows, extras)


def review_estimate(pc: PassContext, unit: ReviewUnit) -> float:
    """Seconds this window is expected to take (reads the database: call it from a thread)."""
    prepared = _prepare_review(pc, unit)
    return prepared.prep.estimate if prepared else 0.0


def _retry_window(unit: ReviewUnit, ranges: Sequence[tuple[int, int]]) -> tuple[int, int]:
    """A window of ``RETRY_WINDOW`` lines inside the unit's, around its first refs."""
    lo, hi = ranges[0]
    for a, b in ranges[1:]:
        if max(hi, b) - min(lo, a) + 1 <= RETRY_WINDOW:
            lo, hi = min(lo, a), max(hi, b)
    pad = max(0, (RETRY_WINDOW - (hi - lo + 1)) // 2)
    start = max(unit.first_line, lo - pad)
    end = min(unit.last_line, start + RETRY_WINDOW - 1)
    start = max(unit.first_line, min(start, end - RETRY_WINDOW + 1))
    return start, end


def _write_review(
    pc: PassContext,
    rp: _ReviewPrep,
    notes: Sequence[ReviewNote],
    extras: Sequence[tuple[ReviewFinding, GroundedExtra]],
) -> int:
    version = prompts.prompt_version("review")
    unit, block = rp.unit, rp.block
    drafts = [
        persist.suggestion_draft(
            extra, g, file=unit.file, lines=block.lines, first_line=block.first_line, model=pc.model
        )
        for extra, g in extras
    ]
    inserted: dict[tuple[int | None, str], int] = {}
    if drafts:
        result = pc.persist(drafts)
        inserted = {(row.line_start, row.rule_id): row.id for row in result.inserted}
    added = 0
    with pc.sf() as s:
        for note in notes:
            fid = unit.finding_ids[note.ref - 1]
            f = s.get(Finding, fid)
            if f is None:
                continue
            sha = prompts.review_input_sha(
                _review_ref(note.ref, rp.prep.rows[fid]), unit.file, block
            )
            persist.upsert_review(
                s,
                f,
                run_id=pc.run_id,
                model=pc.model,
                digest=pc.digest,
                note=note,
                input_sha=sha,
                version=version,
            )
        for (extra, g), draft in zip(extras, drafts, strict=True):
            fid = inserted.get((draft.line_start, draft.rule_id))
            f = s.get(Finding, fid) if fid is not None else None
            if f is None:
                continue
            s.add(
                FindingAi(
                    finding_id=f.id,
                    scan_id=f.scan_id,
                    run_id=pc.run_id,
                    explanation=extra.explanation,
                    fix=extra.fix,
                    grounding=g.grounding,
                    model=pc.model,
                    model_digest=pc.digest,
                    review_prompt_version=version,
                )
            )
            f.grounded = True
            added += 1
        persist.carry_status(s, pc.scan_id, list(inserted.values()))
        s.commit()
    return added


async def run_review_unit(
    pc: PassContext, unit: ReviewUnit, *, attempt: int = 1, boost: bool = False
) -> Requeue:
    counts = pc.counts["review"]
    rp = await asyncio.to_thread(_prepare_review, pc, unit, boost=boost)
    if rp is None:  # the file or every finding is gone
        counts["not_reached"] += len(unit.finding_ids)
        return []
    unit, prep, block = rp.unit, rp.prep, rp.block
    n = len(unit.finding_ids)
    last = block.first_line + len(block.lines) - 1
    reply = await _call(
        pc,
        prep,
        kind="review",
        attempt=attempt,
        finding_ids=unit.finding_ids,
        file=unit.file,
        lines=(block.first_line, last),
        parse=lambda content: parse_review(
            content, refs=range(1, n + 1), extras_cap=rp.extras_allowed
        ),
        salvage=lambda content: salvage_review(
            content, refs=range(1, n + 1), extras_cap=rp.extras_allowed
        ),
    )
    # A cut reply with complete notes counts them; its missing refs go back on the queue below.
    salvaged = reply.outcome == "length" and reply.parsed is not None
    if not salvaged and reply.outcome in ("timeout", "length") and attempt == 1 and n:
        ranges = [
            (prep.rows[fid].line_start or 1, prep.rows[fid].line_end or 1)
            for fid in unit.finding_ids
        ]
        start, end = _retry_window(unit, ranges)
        covered = tuple(
            f for f, (a, _b) in zip(unit.finding_ids, ranges, strict=True) if start <= a <= end
        )
        rest = tuple(f for f in unit.finding_ids if f not in covered)
        assert covered, "the retry window is anchored on the first ref"
        half = replace(unit, first_line=start, last_line=end, finding_ids=covered, extras=False)
        try:
            requeue = await run_review_unit(pc, half, attempt=2)
        except _RUN_ENDING:
            counts["not_reached"] += len(rest)  # the rest never reaches the queue
            raise
        if rest:
            requeue.append((replace(unit, finding_ids=rest, extras=False, marker=False), 1))
        return requeue
    if not salvaged and reply.outcome == "length" and n <= 1 and not boost:
        # The 60-line retry is done (or there is no ref to anchor it): one try with more room.
        return await run_review_unit(pc, unit, attempt=attempt + 1, boost=True)
    where = (
        f"{_findings(n)} in {unit.file}" if n else f"lines {block.first_line}-{last} of {unit.file}"
    )
    if reply.outcome != "ok" and not salvaged:
        await _fail(pc, "review", n, reply.outcome, where)
        return []
    assert isinstance(reply.parsed, ReviewOut) and reply.result is not None
    _learn(pc, reply.result, prep.estimate)
    window = (block.first_line, last)
    notes: list[ReviewNote] = []
    for note in reply.parsed.notes:
        if grounding.ground_note(note, window=window, path=unit.file):
            notes.append(note)
        else:
            counts["ungrounded"] += 1
    taken = [
        (r.line_start, r.line_end)
        for r in rp.file_rows
        if r.line_start is not None and r.line_end is not None
    ]
    extras: list[tuple[ReviewFinding, GroundedExtra]] = []
    for extra in reply.parsed.findings:
        if len(extras) >= pc.suggestions_left:
            break
        g = grounding.ground_extra(extra, lines=block.lines, first_line=block.first_line)
        if g is None:
            counts["ungrounded"] += 1
            continue
        span = (g.line_start, g.line_end)
        if any(grounding.overlaps(span, t) for t in taken):
            continue  # a duplicate of a finding of this file, or of an earlier suggestion
        taken.append(span)
        extras.append((extra, g))
    added = await asyncio.to_thread(_write_review, pc, rp, notes, extras)
    counts["done"] += len(notes)
    counts["suggestions"] += added
    pc.suggestions_left -= added
    answered = {note.ref for note in reply.parsed.notes}
    skipped = tuple(fid for i, fid in enumerate(unit.finding_ids, start=1) if i not in answered)
    requeue: Requeue = []
    if skipped and (attempt == 1 or salvaged):
        requeue.append((replace(unit, finding_ids=skipped, extras=False, marker=False), 2))
    else:
        counts["not_reached"] += len(skipped)
    await _event(pc, "review", f"Checked {where}")
    return requeue


# --- shared ---------------------------------------------------------------------------------


@dataclass(frozen=True)
class _Reply:
    result: ChatResult | None
    outcome: str
    parsed: TriageOut | ReviewOut | None


def _body(pc: PassContext, rendered: Rendered, fmt: dict, num_predict: int) -> dict:
    return build_chat_body(
        pc.model,
        rendered.system,
        rendered.user,
        fmt=fmt,
        num_predict=num_predict,
        num_thread=pc.num_thread,
        force_cpu=pc.force_cpu,
    )


def _findings(n: int) -> str:
    return "1 finding" if n == 1 else f"{n} findings"


async def _call(
    pc: PassContext,
    prep: _Prepared,
    *,
    kind: Kind,
    attempt: int,
    finding_ids: Sequence[int],
    file: str,
    lines: tuple[int, int],
    parse: Callable[[str], TriageOut | ReviewOut],
    salvage: Callable[[str], TriageOut | ReviewOut | None],
) -> _Reply:
    """One generation call, recorded in ``ai_calls`` whatever happens.

    A reply cut by ``num_predict`` stays outcome ``length``; its ``parsed`` holds the complete
    items it salvaged, if any. ``AiCancelled`` propagates (recorded as ``cancelled``); a timeout
    cut by the hard stop raises ``BudgetStop``; every other failure comes back as the reply's
    ``outcome``.
    """
    hard = pc.budget.hard_remaining()
    if hard <= 0:
        pc.counts[kind]["not_reached"] += len(finding_ids)
        raise BudgetStop()
    limit = min(CALL_LIMIT_S, hard)
    result: ChatResult | None = None
    parsed: TriageOut | ReviewOut | None = None
    outcome = "cancelled"  # what is recorded when the call ends without an answer or an error
    started = time.monotonic()
    try:
        result = await pc.client.chat(prep.body, cancel=pc.cancel, total_s=limit)
    except AiCallError as exc:
        outcome = exc.outcome
    else:
        outcome = "ok"
        if result.done_reason == "length":
            outcome = "length"
            parsed = salvage(result.content)
        else:
            try:
                parsed = parse(result.content)
            except OutputInvalid as exc:
                outcome = exc.outcome
    finally:
        await asyncio.to_thread(
            record_call,
            pc.sf,
            run_id=pc.run_id,
            scan_id=pc.scan_id,
            kind=kind,
            attempt=attempt,
            finding_ids=list(finding_ids),
            file=file,
            line_start=lines[0],
            line_end=lines[1],
            prompt=prep.rendered.system + "\n\n" + prep.rendered.user,
            response=result.content if result is not None else "",
            result=result,
            outcome=outcome,
        )
    elapsed = time.monotonic() - started
    if outcome == "timeout" and limit < CALL_LIMIT_S and elapsed >= limit - HARD_STOP_SLACK_S:
        pc.counts[kind]["not_reached"] += len(finding_ids)
        raise BudgetStop()
    return _Reply(result, outcome, parsed)


def _learn(pc: PassContext, result: ChatResult, estimate: float) -> None:
    pc.failures.ok()
    pc.budget.record(result.duration_s, estimate)
    measured = measured_speeds(
        result.prompt_eval_count,
        result.prompt_eval_duration,
        result.eval_count,
        result.eval_duration,
    )
    if measured is not None:
        pc.speeds = Speeds(
            gen_tok_s=ema(pc.speeds.gen_tok_s, measured.gen_tok_s),
            prefill_tok_s=ema(pc.speeds.prefill_tok_s, measured.prefill_tok_s),
        )


async def _event(
    pc: PassContext, kind: Kind, message: str, *, level: str = "info", extra: bool = False
) -> None:
    """Write one AI event; ``extra`` events spend the run's allowance and stop at 0."""
    if extra:
        if pc.extra_events <= 0:
            return
        pc.extra_events -= 1
    await asyncio.to_thread(pc.events.log, PHASES[kind], message, level=level)


async def _fail(pc: PassContext, kind: Kind, n: int, outcome: str, where: str) -> None:
    pc.counts[kind]["failed"] += n
    why = _WHY.get(outcome, "the call failed")
    await _event(pc, kind, f"Local AI could not check {where}: {why}", level="warn", extra=True)
    if pc.failures.failed():
        raise RepeatedFailures()
