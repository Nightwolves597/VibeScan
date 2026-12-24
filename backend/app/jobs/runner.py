"""Single asyncio worker: runs `(kind, key)` jobs one at a time.

`scan` jobs run `run_scan()` in a thread; other kinds are registered in `app.jobs.hooks`. Two
FIFO lanes: jobs a hook queues with `priority=True` run before every normal job still waiting.
"""

import asyncio
import inspect
import logging
from collections import deque
from collections.abc import Callable
from contextlib import suppress

from sqlalchemy import delete, select

from app.config import Settings
from app.db.models import Finding, Scan, ScanEvent, utcnow
from app.jobs import hooks
from app.jobs.cancel import SHUTDOWN, CancelToken
from app.jobs.hooks import SCAN_KIND, JobContext
from app.jobs.pipeline import INTERRUPTED_TEXT, run_scan

log = logging.getLogger("vibescan.runner")

_UNFINISHED = ("queued", "running")
CRASHED_TEXT = "The scan stopped unexpectedly."
CRASHED_HINT = "Upload the project again and start a new scan."
CHECK_AGAIN_HINT = "Start the check again."  # non-code scans: there is nothing to upload

Job = tuple[str, str]  # (kind, key)
_Entry = tuple[str, str, CancelToken]  # a queued job instance and its own token


class JobRunner:
    def __init__(self, session_factory, settings: Settings, run_fn: Callable | None = None) -> None:
        self._session_factory = session_factory
        self._settings = settings
        # Looked up at construction time so tests can monkeypatch app.jobs.runner.run_scan.
        self._run_fn = run_fn if run_fn is not None else run_scan
        self._priority: deque[_Entry] = deque()
        self._normal: deque[_Entry] = deque()
        self._wake: asyncio.Event | None = None  # set when a job arrives or the runner stops
        self._running: Job | None = None
        self._stopping = False
        self.shutdown_grace_s = 5.0  # how long stop() lets the running scan record its failure
        self._task: asyncio.Task | None = None
        # Tokens of the live (queued or running) instances per key, oldest first.
        self._live: dict[str, list[CancelToken]] = {}

    # -- lifecycle ---------------------------------------------------------------------------

    def mark_interrupted(self) -> int:
        """Scans left queued/running by a previous process can never finish: fail them."""
        with self._session_factory() as s:
            rows = s.scalars(select(Scan).where(Scan.status.in_(_UNFINISHED))).all()
            for scan in rows:
                s.execute(delete(Finding).where(Finding.scan_id == scan.id))  # R42
                scan.routes_json = "[]"  # nor its routes document (M3 §7.6)
                scan.status = "failed"
                scan.error_text = INTERRUPTED_TEXT
                scan.finished_at = utcnow()
            s.commit()
            return len(rows)

    def _mark_crashed(self, scan_id: str, hint: str = CRASHED_HINT) -> None:
        """The scan's job itself raised: make sure its scan does not stay queued/running."""
        with self._session_factory() as s:
            scan = s.get(Scan, scan_id)
            if scan is None or scan.status not in _UNFINISHED:
                return
            s.execute(delete(Finding).where(Finding.scan_id == scan_id))  # R42
            scan.routes_json = "[]"  # nor its routes document (M3 §7.6)
            scan.status = "failed"
            scan.error_text = CRASHED_TEXT
            scan.finished_at = utcnow()
            s.add(
                ScanEvent(
                    scan_id=scan_id,
                    phase=scan.phase,
                    level="error",
                    message=f"{CRASHED_TEXT} {hint}",
                )
            )
            s.commit()

    async def start(self) -> None:
        if self._task is not None:
            return
        interrupted = await asyncio.to_thread(self.mark_interrupted)
        if interrupted:
            log.warning("marked %d interrupted scan(s) as failed", interrupted)
        for name, fn in hooks.startup_hooks():
            try:
                await asyncio.to_thread(fn, self._session_factory, self._settings)
            except Exception:  # a failing sweep must not keep the app from starting
                log.exception("startup hook %s failed", name)
        self._wake = asyncio.Event()
        self._stopping = False
        hooks.set_app_loop(asyncio.get_running_loop())
        hooks.set_job_submitter(self.submit)
        self._task = asyncio.create_task(self._worker(), name="vibescan-job-worker")

    async def stop(self) -> None:
        self._stopping = True
        for tokens in list(self._live.values()):
            for token in tokens:
                token.set(SHUTDOWN)  # a running Bandit child dies within one watchdog poll
        task, self._task = self._task, None
        if task is None:
            return
        if self._wake is not None:
            self._wake.set()  # wakes an idle worker so it can exit
        # A scan thread cannot be interrupted, but it notices the token within a poll and records
        # itself as failed (not cancelled); give it a moment before abandoning the thread.
        done, _ = await asyncio.wait({task}, timeout=self.shutdown_grace_s)
        if not done:
            task.cancel()
            with suppress(asyncio.CancelledError):
                await task
        if hooks.app_loop() is asyncio.get_running_loop():
            hooks.set_app_loop(None)  # only this runner's own loop: a newer app may have rebound
        if hooks.job_submitter() == self.submit:
            hooks.set_job_submitter(None)

    # -- API used by the routers -----------------------------------------------------------

    async def submit(self, kind: str, key: str, *, priority: bool = False) -> None:
        """Queue a job: FIFO, or ahead of every non-priority job still waiting."""
        if self._wake is None:
            raise RuntimeError("JobRunner.start() has not been awaited")
        if kind not in hooks.job_kinds():
            raise ValueError(f"unknown job kind {kind!r}")
        token = CancelToken()  # one per instance: never inherits an earlier instance's cancel
        self._live.setdefault(key, []).append(token)
        (self._priority if priority else self._normal).append((kind, key, token))
        self._wake.set()

    async def enqueue(self, scan_id: str) -> None:
        await self.submit(SCAN_KIND, scan_id)

    def busy(self) -> Job | None:
        """The job being executed now."""
        return self._running

    def pending(self) -> list[Job]:
        """Queued jobs in run order (priority lane first), excluding `busy()`."""
        return [(kind, key) for kind, key, _ in (*self._priority, *self._normal)]

    def token_for(self, key: str) -> CancelToken:
        """The newest live instance's token; with none, a new detached token that is not stored."""
        tokens = self._live.get(key)
        return tokens[-1] if tokens else CancelToken()

    def is_active(self, key: str) -> bool:
        return key in self._live

    @property
    def queue_size(self) -> int:
        return len(self.pending())

    def request_cancel(self, key: str) -> bool:
        tokens = self._live.get(key)
        if not tokens:
            return False
        for token in tokens:
            token.set()
        return True

    # -- worker --------------------------------------------------------------------------------

    def _take(self) -> _Entry | None:
        if self._priority:
            return self._priority.popleft()
        return self._normal.popleft() if self._normal else None

    async def _worker(self) -> None:
        assert self._wake is not None
        while not self._stopping:
            entry = self._take()
            if entry is None:
                self._wake.clear()
                await self._wake.wait()
                continue
            kind, key, token = entry
            self._running = (kind, key)
            try:
                if kind == SCAN_KIND:
                    await self._run_scan(key, token)
                else:
                    await self._run_job(kind, key, token)
            finally:
                self._running = None
                self._discard(key, token)

    def _discard(self, key: str, token: CancelToken) -> None:
        """Forget one finished instance's token (by identity); keep newer instances' tokens."""
        tokens = self._live.get(key, [])
        tokens[:] = [t for t in tokens if t is not token]
        if not tokens:
            self._live.pop(key, None)

    async def _run_scan(self, scan_id: str, token: CancelToken) -> None:
        try:
            await asyncio.to_thread(
                self._run_fn, scan_id, self._session_factory, self._settings, token
            )
        except asyncio.CancelledError:
            raise
        except Exception:  # one bad scan must not stop the worker
            log.exception("scan %s crashed inside the worker", scan_id)
            try:
                await asyncio.to_thread(self._mark_crashed, scan_id)
            except Exception:
                log.exception("scan %s: could not record the crash", scan_id)

    async def _run_job(self, kind: str, key: str, token: CancelToken) -> None:
        """A registered non-scan job: async ones run on the loop, sync ones in a thread."""
        fn = hooks.job_kind(kind)
        if fn is None:
            log.error("job %s/%s dropped: its kind is no longer registered", kind, key)
            return
        ctx = JobContext(kind, key, self._session_factory, self._settings, token)
        try:
            if inspect.iscoroutinefunction(fn):
                await fn(key, ctx)
            else:
                await asyncio.to_thread(fn, key, ctx)
        except asyncio.CancelledError:
            raise
        except Exception:  # the job's own rows are the job's business, unless it owns a scan
            log.exception("job %s/%s failed inside the worker", kind, key)
            if hooks.owns_scan(kind):
                try:
                    await asyncio.to_thread(self._mark_crashed, key, CHECK_AGAIN_HINT)
                except Exception:
                    log.exception("job %s/%s: could not record the crash", kind, key)
