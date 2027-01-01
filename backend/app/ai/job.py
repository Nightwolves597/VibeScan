"""The AI job: the after-summary hook that queues it and the ``ai_run`` job itself (R6, R32).

The hook runs after the scan is ``done``: it only writes the ``ai_runs`` row and, when Ollama
passes the quick readiness check, queues ``("ai_run", "ai:<scan_id>")`` ahead of waiting scans.
The job (both triggers) reads settings when it starts, runs the gates, plans the work (carrying
earlier answers forward), warms the model up, runs triage batches and review windows under the
time budget, and always ends with unload, re-summary, one final event and ``finish_run``. It never
writes ``scans.status``, ``phase`` or ``progress_pct``: every event is log-only.
"""

from __future__ import annotations

import asyncio
import json
import logging
import time
from collections import deque
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, replace

from sqlalchemy import event, func, select
from sqlalchemy.orm import Session, sessionmaker

from app.ai import calibrate, chunking, models, passes, persist, prompts, runs, sanitize
from app.ai.budget import (
    WARMUP_NUM_PREDICT,
    Budget,
    PlannedUnit,
    Speeds,
    ema,
    measured_speeds,
    order_plan,
)
from app.ai.chunking import ReviewUnit, TriageBatch
from app.ai.client import AiCallError, AiCancelled, AiTimeouts, OllamaClient, build_chat_body
from app.ai.prompts import CodeBlock
from app.ai.schemas import REVIEW_GRAMMAR
from app.capabilities import Capabilities
from app.db.models import AiRun, Finding, ScanFile
from app.findings.categories import REAL_CATEGORIES
from app.jobs.cancel import SHUTDOWN
from app.jobs.hooks import HookContext, JobContext, ai_job_key, build_context, job_scan_id

log = logging.getLogger("vibescan.ai.job")

TIMEOUTS: AiTimeouts = AiTimeouts()
CLOCK: Callable[[], float] = time.monotonic
SUPPORTED_MODES = ("full", "targeted")

AI_RUN_KIND = "ai_run"
DEFAULT_BUDGET_MIN = 10
WARMUP_PHASE = "ai_warmup"
INJECTION_RULE = "vibescan.meta.prompt_injection"
GPU_WARNING = "Ollama is using the GPU even though Force CPU is on"
ERROR_TEXT_MAX = 300
_URGENT_SEVERITIES = ("critical", "high")
_REVIEW_FIRST, _REVIEW_LATER = 2, 4  # plan order: triage 1, review 2, triage 3, review 4


def make_client(url: str, server: str | None = None) -> OllamaClient:
    return models.connect(url, server, timeouts=TIMEOUTS, clock=CLOCK)


def _budget_s(values: Mapping[str, object]) -> int:
    minutes = values.get("ai_time_budget_min")
    if not isinstance(minutes, int) or isinstance(minutes, bool) or minutes < 1:
        minutes = DEFAULT_BUDGET_MIN
    return minutes * 60


def _tag(values: Mapping[str, object]) -> str | None:
    tag = values.get("model_tag")
    return tag if isinstance(tag, str) else None


def _skip(sf: sessionmaker[Session], events, run_id: int, reason: str) -> None:
    """End a run ``skipped`` with one info event (only when this call ended it)."""
    if runs.finish_run(sf, run_id, "skipped", reason):
        events.log(WARMUP_PHASE, f"Local AI skipped: {reason}")


# -- the after-summary hook --------------------------------------------------------------------


async def queue_ai_after_scan(ctx: HookContext) -> None:
    """Write the scan's ``ai_runs`` row and queue its AI job; never runs AI inline (R32)."""
    requested = {
        "triage": ctx.ai_options.get("triage") is True,
        "review": ctx.ai_options.get("review") is True,
    }
    if not any(requested.values()):
        return
    sf = ctx.session_factory
    run_id = await asyncio.to_thread(
        runs.create_run,
        sf,
        ctx.scan_id,
        trigger="scan",
        requested=requested,
        budget_s=_budget_s(ctx.app_settings),
    )
    try:
        reason: str | None = None
        if ctx.mode not in SUPPORTED_MODES:
            reason = "unsupported_mode"
        else:
            ready = await models.quick_check(
                ctx.settings.ollama_url,
                _tag(ctx.app_settings),
                models.server_of(ctx.app_settings),
            )
            if not ready.ready:
                reason = ready.reason or "ollama_unreachable"
            else:
                try:
                    await ctx.submit(AI_RUN_KIND, ai_job_key(ctx.scan_id))
                except RuntimeError:
                    reason = "not_started"
    except BaseException:
        # The hook failed or was cut short: no job will ever pick this row up.
        _skip(sf, ctx.events, run_id, "not_started")
        raise
    if reason is not None:
        await asyncio.to_thread(_skip, sf, ctx.events, run_id, reason)


# -- the job -----------------------------------------------------------------------------------


def _claim(sf: sessionmaker[Session], scan_id: str, budget_s: int) -> tuple[int, dict, bool] | None:
    """The scan's queued run with its budget re-read from the settings (R3); None when gone."""
    with sf() as s:
        run = runs.active_run(s, scan_id)
        if run is None or run.status != "queued":
            return None
        run.budget_s = budget_s
        s.commit()
        try:
            raw = json.loads(run.requested_json or "{}")
        except ValueError:
            raw = {}
        raw = raw if isinstance(raw, dict) else {}
        requested = {"triage": raw.get("triage") is True, "review": raw.get("review") is True}
        return run.id, requested, bool(run.force)


async def run_ai_job(key: str, jctx: JobContext) -> None:
    """Run one queued AI job (``trigger`` scan or rerun) for the scan behind ``key``."""
    scan_id = job_scan_id(AI_RUN_KIND, key)
    if scan_id is None:
        return
    hctx = await asyncio.to_thread(
        build_context,
        jctx.session_factory,
        scan_id,
        jctx.settings,
        jctx.cancel,
        capabilities=Capabilities(),
    )
    if hctx is None:  # the scan was deleted
        return
    claimed = await asyncio.to_thread(
        _claim, hctx.session_factory, scan_id, _budget_s(hctx.app_settings)
    )
    if claimed is None:  # cancelled while queued, or swept
        return
    run_id, requested, force = claimed
    client = make_client(hctx.settings.ollama_url, models.server_of(hctx.app_settings))
    try:
        await _AiJob(hctx, jctx, client, run_id, requested, force).run()
    finally:
        await client.aclose()


class _Ending(Exception):
    def __init__(self, status: str, reason: str | None) -> None:
        super().__init__(reason)
        self.status = status
        self.reason = reason


def _finding_ids(payload: object) -> tuple[int, ...]:
    return tuple(getattr(payload, "finding_ids", ()))


def _hints(raw: str | None) -> list[str]:
    try:
        value = json.loads(raw or "[]")
    except ValueError:
        return []
    return [str(v) for v in value] if isinstance(value, list) else []


@dataclass
class _Plan:
    triage: list[TriageBatch]
    review: list[tuple[ReviewUnit, int]]  # (unit, plan priority), capped at REVIEW_CALLS_MAX
    eligible: int
    reused: int
    review_missing: bool


class _AiJob:
    def __init__(
        self,
        hctx: HookContext,
        jctx: JobContext,
        client: OllamaClient,
        run_id: int,
        requested: dict[str, bool],
        force: bool,
    ) -> None:
        self.hctx = hctx
        self.jctx = jctx
        self.sf = hctx.session_factory
        self.scan_id = hctx.scan_id
        self.client = client
        self.run_id = run_id
        self.requested = requested
        self.force = force
        self.values = hctx.app_settings  # read when the job started (R3)
        self.force_cpu = self.values.get("ai_force_cpu") is not False
        self.counts = runs.empty_counts()
        self.status = "done"
        self.reason: str | None = None
        self.error_text: str | None = None
        self.phase = WARMUP_PHASE
        self.gated = False
        self.model = ""
        self.digest = ""
        self.ollama_version: str | None = None
        self.loaded: list[dict] = []
        self.speeds: Speeds | None = None
        self.calibrated = False
        self.measured = False
        self.budget: Budget | None = None
        self.wrote = False  # the plan committed finding changes (they need the re-summary)
        self.pc: passes.PassContext | None = None
        self.queue: deque[tuple[PlannedUnit, int]] = deque()
        self.review_started = False
        self._sources: dict[str, list[str] | None] = {}
        self._file_info: dict[str, tuple[str | None, list[str]]] = {}
        self._scanned: list[str] = []

    # -- seams handed to the passes

    def source_for(self, path: str) -> list[str] | None:
        if path not in self._sources:
            self._sources[path] = chunking.read_source(self.hctx.workspace_src, path)
        return self._sources[path]

    def file_info(self, path: str) -> tuple[str | None, list[str]]:
        return self._file_info.get(path, (None, []))

    # -- the run

    async def run(self) -> None:
        # The budget counts from the job's start (spec §8), so readiness and planning use it too.
        self.budget = Budget(_budget_s(self.values), clock=CLOCK)
        try:
            self._check_cancel()
            await self._gates()
            self.gated = True
            self._check_cancel()
            plan = await asyncio.to_thread(self._plan)
            self._check_cancel()
            await self._start(plan)
            if not self.queue:
                if plan.review_missing:
                    raise _Ending("done", "workspace_missing")
                raise _Ending("done", None if plan.reused else "no_eligible_findings")
            await self._warmup()
            budget_hit = await self._loop()
            if budget_hit:
                self._set("done", "budget_exhausted")
            elif plan.review_missing:
                self._set("done", "workspace_missing")
        except _Ending as end:
            self._set(end.status, end.reason)
        except AiCancelled:
            self._cancelled()
        except passes.RepeatedFailures:
            self._set("degraded", "repeated_failures")
        except passes.BudgetStop:
            self._set("done", "budget_exhausted")
        except asyncio.CancelledError:
            self._set("degraded", "server_stopped")
            raise
        except Exception as exc:
            log.exception("AI job for scan %s failed", self.scan_id)
            self._set("degraded", "internal_error")
            self.error_text = f"{type(exc).__name__}: {exc}"[:ERROR_TEXT_MAX]
        finally:
            await self._finish()

    def _set(self, status: str, reason: str | None) -> None:
        self.status, self.reason = status, reason

    def _cancelled(self) -> None:
        if self.jctx.cancel.reason == SHUTDOWN:
            self._set("degraded", "server_stopped")
        else:
            self._set("cancelled", "cancelled_by_user")

    def _check_cancel(self) -> None:
        if self.jctx.cancel.is_set():
            raise AiCancelled()

    async def _log(self, message: str, *, level: str = "info", phase: str | None = None) -> None:
        await asyncio.to_thread(self.hctx.events.log, phase or self.phase, message, level=level)

    # -- step 2: gates

    async def _gates(self) -> None:
        try:
            async with asyncio.timeout(models.QUICK_CHECK_TIMEOUT_S):
                ready = await models.check_ready(self.client, _tag(self.values))
        except TimeoutError:
            raise _Ending("skipped", "ollama_unreachable") from None
        if not ready.ready or ready.model is None:
            raise _Ending("skipped", ready.reason or "ollama_unreachable")
        self.model = ready.model
        self.digest = ready.digest or ""
        self.ollama_version = ready.version
        self.loaded = await self._ps()
        names = {str(m.get("name") or m.get("model")) for m in self.loaded}
        if not ready.fits_ram(names, force_cpu=self.force_cpu):
            raise _Ending("skipped", "low_memory")

    async def _ps(self) -> list[dict]:
        try:
            return await self.client.ps()
        except AiCallError:
            return []

    # -- step 3: plan

    def _plan(self) -> _Plan:
        triage_version = prompts.prompt_version("triage")
        review_version = prompts.prompt_version("review")
        reused: set[int] = set()
        triage: list[TriageBatch] = []
        review: list[tuple[ReviewUnit, int]] = []
        review_missing = False
        with self.sf() as s:
            flushed: list[bool] = []  # autoflush and the explicit flush below both count
            event.listen(s, "after_flush", lambda *_: flushed.append(True))
            for row in s.scalars(select(ScanFile).where(ScanFile.scan_id == self.scan_id)):
                self._file_info[row.rel_path] = (row.language, _hints(row.framework_hints))
                if row.skipped_reason is None and row.language is not None:
                    self._scanned.append(row.rel_path)
            rows = list(
                s.scalars(
                    select(Finding).where(Finding.scan_id == self.scan_id).order_by(Finding.id)
                )
            )
            eligible = chunking.eligible(rows)
            by_id = {f.id: f for f in eligible}
            previous = {} if self.force else persist.previous_ai(s, self.scan_id)
            if self.requested["triage"]:
                triage = self._plan_triage(s, eligible, by_id, previous, reused, triage_version)
            s.flush()  # carried triage rows must be visible to the review carry below
            if self.requested["review"]:
                if self.hctx.workspace_src is None:
                    review_missing = True
                else:
                    review = self._plan_review(s, eligible, by_id, previous, reused, review_version)
            self._check_cancel()  # leaving the block uncommitted rolls the plan writes back
            s.flush()
            s.commit()
            # Only a plan that carried results changed the scan; an empty one wrote nothing, so a
            # cancel before `start_run` still ends silently (see `_finish`).
            self.wrote = bool(flushed)
        self._check_cancel()
        self._injection_prepass([b.file for b in triage] + [u.file for u, _p in review])
        units = [PlannedUnit("triage", b.priority, 0.0, b) for b in triage]
        units += [PlannedUnit("review", p, 0.0, u) for u, p in review]
        self.queue = deque((unit, 1) for unit in order_plan(units))
        return _Plan(triage, review, len(eligible), len(reused), review_missing)

    def _plan_triage(
        self,
        s: Session,
        eligible: list[Finding],
        by_id: dict[int, Finding],
        previous: dict,
        reused: set[int],
        version: str,
    ) -> list[TriageBatch]:
        counts = self.counts["triage"]
        keep: list[Finding] = []
        for batch in chunking.triage_batches(eligible, self.source_for, model=self.model):
            for ref, fid in batch.refs.items():
                f = by_id[fid]
                counts["planned"] += 1
                prev = previous.get(fid)
                if prev is not None:
                    block = passes.window_block(batch.blocks, batch.windows[ref])
                    ref_row = passes._triage_ref(ref, passes._snapshot(f))
                    sha = prompts.triage_input_sha(ref_row, batch.file, block)
                    if persist.carry_triage(
                        s,
                        f,
                        prev,
                        run_id=self.run_id,
                        digest=self.digest,
                        input_sha=sha,
                        version=version,
                    ):
                        counts["carried"] += 1
                        reused.add(fid)
                        continue
                keep.append(f)
        return chunking.triage_batches(keep, self.source_for, model=self.model)

    def _plan_review(
        self,
        s: Session,
        eligible: list[Finding],
        by_id: dict[int, Finding],
        previous: dict,
        reused: set[int],
        version: str,
    ) -> list[tuple[ReviewUnit, int]]:
        counts = self.counts["review"]
        by_file: dict[str, list[Finding]] = {}
        for f in eligible:
            by_file.setdefault(f.file or "", []).append(f)
        finding_units: list[tuple[ReviewUnit, int]] = []
        for unit in chunking.review_units(by_file, self.source_for, model=self.model):
            counts["planned"] += len(unit.finding_ids)
            block = self._review_block(unit)
            left: list[int] = []
            for fid in unit.finding_ids:
                prev = previous.get(fid)
                if prev is not None and block is not None:
                    ref_row = passes._review_ref(1, passes._snapshot(by_id[fid]))
                    sha = prompts.review_input_sha(ref_row, unit.file, block)
                    if persist.carry_review(
                        s,
                        by_id[fid],
                        prev,
                        run_id=self.run_id,
                        digest=self.digest,
                        input_sha=sha,
                        version=version,
                    ):
                        counts["carried"] += 1
                        reused.add(fid)
                        continue
                left.append(fid)
            if left:
                rows = [by_id[fid] for fid in unit.finding_ids]
                urgent = any(
                    f.severity in _URGENT_SEVERITIES or f.category in chunking.MARKER_CATEGORIES
                    for f in rows
                )
                priority = _REVIEW_FIRST if urgent else _REVIEW_LATER
                finding_units.append((replace(unit, finding_ids=tuple(left)), priority))
        finding_units.sort(key=lambda pair: pair[1])  # the cap keeps the urgent windows
        sources = {
            path: lines
            for path in self._scanned
            if path not in by_file and (lines := self.source_for(path))
        }
        markers = chunking.marker_units(sources, categories=self.hctx.categories)
        units = finding_units + [(u, _REVIEW_LATER) for u in markers]
        for unit, _p in units[chunking.REVIEW_CALLS_MAX :]:
            counts["not_reached"] += len(unit.finding_ids)
        return units[: chunking.REVIEW_CALLS_MAX]

    def _review_block(self, unit: ReviewUnit) -> CodeBlock | None:
        """The code a review unit shows (the input of its review sha), as the pass builds it."""
        lines = self.source_for(unit.file)
        if not lines:
            return None
        first, last = max(1, unit.first_line), min(len(lines), unit.last_line)
        if first > last:
            return None
        return CodeBlock(first, tuple(lines[first - 1 : last]))

    def _injection_prepass(self, files: Iterable[str]) -> None:
        """One visible meta finding per file that talks to AI tools, before any of it is sent."""
        with self.sf() as s:
            flagged = set(
                s.scalars(
                    select(Finding.file).where(
                        Finding.scan_id == self.scan_id, Finding.rule_id == INJECTION_RULE
                    )
                )
            )
        drafts = []
        for path in dict.fromkeys(files):
            if path in flagged:
                continue
            lines = self.source_for(path)
            hits = sanitize.scan_injection(lines) if lines else []
            if lines and hits:
                drafts.append(sanitize.injection_draft(path, lines, hits))
        if drafts:
            result = self.hctx.persist(drafts)
            with self.sf() as s:
                persist.carry_status(s, self.scan_id, [row.id for row in result.inserted])
                s.commit()

    # -- step 4: start and warm-up

    async def _start(self, plan: _Plan) -> None:
        self.speeds, self.calibrated = calibrate.stored_speeds(self.values, self.model)
        started = await asyncio.to_thread(
            runs.start_run,
            self.sf,
            self.run_id,
            model=self.model,
            digest=self.digest or None,
            ollama_version=self.ollama_version,
            speeds=self.speeds,
        )
        if not started:  # ai-cancel finished the queued run while the job checked and planned
            raise AiCancelled()
        await asyncio.to_thread(
            runs.update_run, self.sf, self.run_id, phase=WARMUP_PHASE, counts=self.counts
        )
        if plan.reused:
            await self._log(f"Reused {plan.reused} AI results from the previous scan")

    async def _warmup(self) -> None:
        rendered = prompts.render_warmup(prompts.new_nonce())
        body = build_chat_body(
            self.model,
            rendered.system,
            rendered.user,
            fmt=REVIEW_GRAMMAR,
            num_predict=WARMUP_NUM_PREDICT,
            num_thread=models.num_thread(),
            force_cpu=self.force_cpu,
        )
        prompt = rendered.system + "\n\n" + rendered.user
        result = None
        assert self.budget is not None
        for attempt in (1, 2):
            self._check_cancel()
            # The warm-up may not outlive the hard stop (budget + 60 s) either.
            limit = min(TIMEOUTS.warmup, self.budget.hard_remaining())
            if limit <= 0:
                raise passes.BudgetStop()
            outcome = "cancelled"
            t0 = time.monotonic()
            try:
                result = await self.client.chat(
                    body, cancel=self.jctx.cancel, warmup=True, total_s=limit
                )
                outcome = "ok"
            except AiCallError as exc:
                outcome = exc.outcome
            finally:
                await asyncio.to_thread(
                    runs.record_call,
                    self.sf,
                    run_id=self.run_id,
                    scan_id=self.scan_id,
                    kind="warmup",
                    attempt=attempt,
                    finding_ids=[],
                    file=None,
                    line_start=None,
                    line_end=None,
                    prompt=prompt,
                    response=result.content if result is not None else "",
                    result=result,
                    outcome=outcome,
                )
            if result is not None:
                break
            elapsed = time.monotonic() - t0
            cut = limit < TIMEOUTS.warmup and elapsed >= limit - passes.HARD_STOP_SLACK_S
            if outcome == "timeout" and cut:
                raise passes.BudgetStop()
        if result is None:
            raise _Ending("degraded", "warmup_failed")
        measured = measured_speeds(
            result.prompt_eval_count,
            result.prompt_eval_duration,
            result.eval_count,
            result.eval_duration,
        )
        assert self.speeds is not None
        if measured is not None:
            self.measured = True
            if self.calibrated:
                measured = Speeds(
                    ema(self.speeds.gen_tok_s, measured.gen_tok_s),
                    ema(self.speeds.prefill_tok_s, measured.prefill_tok_s),
                )
            self.speeds = measured
            await asyncio.to_thread(
                runs.update_run,
                self.sf,
                self.run_id,
                gen_tok_s=measured.gen_tok_s,
                prefill_tok_s=measured.prefill_tok_s,
            )
        if self.force_cpu and any(_on_gpu(m) for m in await self._ps()):
            await self._log(GPU_WARNING, level="warn")

    # -- step 5: the loop

    def _pass_context(self) -> passes.PassContext:
        assert self.budget is not None and self.speeds is not None
        return passes.PassContext(
            sf=self.sf,
            scan_id=self.scan_id,
            run_id=self.run_id,
            client=self.client,
            model=self.model,
            digest=self.digest,
            num_thread=models.num_thread(),
            force_cpu=self.force_cpu,
            cancel=self.jctx.cancel,
            budget=self.budget,
            speeds=self.speeds,
            counts=self.counts,
            failures=runs.FailureCounter(),
            events=self.hctx.events,
            source_for=self.source_for,
            file_info=self.file_info,
            categories=list(self.hctx.categories or [c.value for c in REAL_CATEGORIES]),
            persist=self.hctx.persist,
        )

    def _estimate(self, kind: str, payload: object) -> float:
        assert self.pc is not None
        if kind == "triage":
            assert isinstance(payload, TriageBatch)
            return passes.triage_estimate(self.pc, payload)
        assert isinstance(payload, ReviewUnit)
        return passes.review_estimate(self.pc, payload)

    def _estimate_queue(self) -> None:
        for unit, _attempt in self.queue:
            unit.est_s = self._estimate(unit.kind, unit.payload)

    async def _loop(self) -> bool:
        """Run the planned units; True when the budget stopped the run."""
        self.pc = self._pass_context()
        await asyncio.to_thread(self._estimate_queue)
        budget = self.budget
        assert budget is not None
        while self.queue:
            self._check_cancel()
            unit, attempt = self.queue[0]
            if not budget.fits(unit.est_s):
                return True  # this unit and every later one are counted not_reached at the end
            self.queue.popleft()
            if unit.kind == "review" and not self.review_started:
                self.review_started = True
                self.pc.suggestions_left = await asyncio.to_thread(self._clear_suggestions)
            await self._set_phase(passes.PHASES[unit.kind])
            if unit.kind == "triage":
                assert isinstance(unit.payload, TriageBatch)
                requeue = await passes.run_triage_unit(self.pc, unit.payload, attempt=attempt)
            else:
                assert isinstance(unit.payload, ReviewUnit)
                requeue = await passes.run_review_unit(self.pc, unit.payload, attempt=attempt)
            for item, again in reversed(requeue):
                est = await asyncio.to_thread(self._estimate, unit.kind, item)
                self.queue.appendleft((PlannedUnit(unit.kind, unit.priority, est, item), again))
            await asyncio.to_thread(
                runs.update_run,
                self.sf,
                self.run_id,
                phase=self.phase,
                used_s=budget.used(),
                eta_s=budget.eta(u.est_s for u, _a in self.queue),
                counts=self.counts,
            )
        return False

    async def _set_phase(self, phase: str) -> None:
        if phase != self.phase:
            self.phase = phase
            await asyncio.to_thread(runs.update_run, self.sf, self.run_id, phase=phase)

    def _clear_suggestions(self) -> int:
        """Drop untriaged AI suggestions of earlier runs; how many this run may still add."""
        with self.sf() as s:
            persist.delete_open_suggestions(s, self.scan_id)
            s.commit()
            kept = s.scalar(
                select(func.count())
                .select_from(Finding)
                .where(Finding.scan_id == self.scan_id, Finding.source_tool == "ai")
            )
        return max(0, persist.SUGGESTIONS_MAX - int(kept or 0))

    # -- step 7: endings

    async def _finish(self) -> None:
        if not self.wrote and await asyncio.to_thread(runs.is_terminal, self.sf, self.run_id):
            # ai-cancel already ended the queued run and this job changed nothing: stay silent.
            return
        for unit, _attempt in self.queue:
            self.counts[unit.kind]["not_reached"] += len(_finding_ids(unit.payload))
        self.queue.clear()
        if self.gated:
            await self._wrap_up()
        try:
            await asyncio.to_thread(self._final_event)
        except Exception:
            log.exception("AI job for scan %s: could not write its final event", self.scan_id)
        await asyncio.to_thread(
            runs.finish_run,
            self.sf,
            self.run_id,
            self.status,
            self.reason,
            error_text=self.error_text,
        )

    async def _wrap_up(self) -> None:
        """Unload, fold the measured speeds, store the counts and re-summarise the scan."""
        await self.client.unload(self.model)  # never raises
        try:
            fields: dict = {"counts": self.counts, "eta_s": None}
            if self.budget is not None:
                fields["used_s"] = self.budget.used()
            await asyncio.to_thread(runs.update_run, self.sf, self.run_id, **fields)
            await asyncio.to_thread(self._fold)
            stats = await asyncio.to_thread(self._stats)
            if stats is not None:
                await asyncio.to_thread(self.hctx.rescore, stats)
        except Exception:
            log.exception("AI job for scan %s: could not wrap up", self.scan_id)

    def _fold(self) -> None:
        """Fold this run's speeds into the stored pair, once a call succeeded and measured."""
        speeds = self.pc.speeds if self.pc is not None else self.speeds
        learned = self.pc is not None and speeds != self.speeds  # a unit measured new speeds
        if speeds is None or not (self.measured or learned):
            return
        with self.sf() as s:
            run = s.get(AiRun, self.run_id)
            calls_ok = run.calls_ok if run is not None else 0
        if calls_ok >= 1:
            calibrate.fold_speeds(self.sf, self.model, self.digest or None, speeds)

    def _stats(self) -> dict | None:
        """``summary.ai`` with the run's final status (the row is finished after the rescore)."""
        with self.sf() as s, s.no_autoflush:
            run = s.get(AiRun, self.run_id)
            if run is None:
                return None
            run.status, run.reason = self.status, self.reason
            stats = persist.ai_stats(s, run)
            s.rollback()
            return stats

    def _final_event(self) -> None:
        events = self.hctx.events
        if not self.gated:
            if self.status == "skipped":
                events.log(WARMUP_PHASE, f"Local AI skipped: {self.reason}")
            else:
                level = "warn" if self.status == "degraded" else "info"
                events.log(WARMUP_PHASE, f"Local AI stopped: {self.reason}", level=level)
            return
        primary = self.counts["triage" if self.requested["triage"] else "review"]
        done = primary["done"] + primary["carried"]
        message = f"Local AI: {done} of {primary['planned']} findings checked"
        not_reached = primary["not_reached"]
        if not_reached > 0:
            message += f", {not_reached} not reached"
            if self.reason == "budget_exhausted":
                message += " (time budget)"
        level = "warn" if self.status == "degraded" else "info"
        events.log(self.phase, message, level=level)


def _on_gpu(entry: dict) -> bool:
    vram = entry.get("size_vram")
    return isinstance(vram, int | float) and not isinstance(vram, bool) and vram > 0
