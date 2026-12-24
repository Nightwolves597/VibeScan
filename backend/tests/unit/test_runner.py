import asyncio
import threading

import pytest
from sqlalchemy import select

from app.db.models import Finding, Scan, ScanEvent
from app.db.session import SessionFactory, init_db, make_engine
from app.jobs import hooks
from app.jobs.cancel import SHUTDOWN, CancelToken
from app.jobs.runner import CRASHED_TEXT, INTERRUPTED_TEXT, JobRunner


@pytest.fixture
def sf(settings):
    settings.ensure_dirs()
    engine = make_engine(settings.db_path)
    init_db(engine)
    return SessionFactory(engine)


class Recorder:
    def __init__(self):
        self.calls: list[tuple[str, CancelToken]] = []
        self.started = threading.Event()
        self.release = threading.Event()
        self.threads: set[str] = set()

    def __call__(self, scan_id, session_factory, settings, cancel):
        self.threads.add(threading.current_thread().name)
        self.calls.append((scan_id, cancel))
        self.started.set()
        if scan_id == "slow":
            self.release.wait(5)


async def _wait_for(pred, timeout=5.0):
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    while not pred():
        if loop.time() > deadline:
            raise AssertionError("condition not met in time")
        await asyncio.sleep(0.02)


async def test_runner_processes_jobs_in_order_off_the_event_loop(sf, settings):
    rec = Recorder()
    runner = JobRunner(sf, settings, run_fn=rec)
    await runner.start()
    try:
        await runner.enqueue("a")
        await runner.enqueue("b")
        await _wait_for(lambda: len(rec.calls) == 2)
    finally:
        await runner.stop()
    assert [c[0] for c in rec.calls] == ["a", "b"]
    assert rec.threads and threading.main_thread().name not in rec.threads  # ran via to_thread
    assert all(isinstance(c[1], CancelToken) for c in rec.calls)


async def test_token_for_is_stable_and_request_cancel_sets_it(sf, settings):
    rec = Recorder()
    runner = JobRunner(sf, settings, run_fn=rec)
    await runner.start()
    try:
        assert runner.request_cancel("unknown") is False
        await runner.enqueue("slow")
        await asyncio.get_running_loop().run_in_executor(None, rec.started.wait, 5)
        token = runner.token_for("slow")
        assert runner.token_for("slow") is token
        assert runner.is_active("slow") is True
        assert runner.request_cancel("slow") is True
        assert token.is_set() is True
        assert rec.calls[0][1] is token
        rec.release.set()
        await _wait_for(lambda: not runner.is_active("slow"))
        assert runner.request_cancel("slow") is False  # finished: nothing to cancel
    finally:
        rec.release.set()
        await runner.stop()


async def test_queued_job_can_be_cancelled_before_it_starts(sf, settings):
    rec = Recorder()
    runner = JobRunner(sf, settings, run_fn=rec)
    await runner.start()
    try:
        await runner.enqueue("slow")
        await runner.enqueue("later")
        assert runner.request_cancel("later") is True
        assert runner.token_for("later").is_set()
        rec.release.set()
        await _wait_for(lambda: len(rec.calls) == 2)
    finally:
        rec.release.set()
        await runner.stop()


async def test_worker_survives_exceptions_in_run_fn(sf, settings):
    calls = []

    def boom(scan_id, *_):
        calls.append(scan_id)
        if scan_id == "bad":
            raise RuntimeError("kaboom")

    runner = JobRunner(sf, settings, run_fn=boom)
    await runner.start()
    try:
        await runner.enqueue("bad")
        await runner.enqueue("good")
        await _wait_for(lambda: calls == ["bad", "good"])
    finally:
        await runner.stop()


async def test_stop_sets_tokens_and_returns_promptly(sf, settings):
    rec = Recorder()
    runner = JobRunner(sf, settings, run_fn=rec)
    runner.shutdown_grace_s = 0.2  # the blocked fake thread never reacts to the token
    await runner.start()
    await runner.enqueue("slow")
    await asyncio.get_running_loop().run_in_executor(None, rec.started.wait, 5)
    token = runner.token_for("slow")
    await asyncio.wait_for(runner.stop(), timeout=5)  # returns while the thread still blocks
    assert token.is_set() is True and token.reason == "shutdown"
    rec.release.set()  # let the blocked thread finish
    await runner.stop()  # idempotent


def test_start_marks_interrupted_scans_failed(sf, settings):
    with sf() as s:
        s.add(Scan(id="q", mode="full", status="queued", phase="queued", progress_pct=0))
        s.add(Scan(id="r", mode="full", status="running", phase="bandit", progress_pct=55))
        s.add(Scan(id="d", mode="full", status="done", phase="done", progress_pct=100))
        s.commit()
    runner = JobRunner(sf, settings, run_fn=lambda *a: None)

    async def go():
        await runner.start()
        await runner.stop()

    asyncio.run(go())
    with sf() as s:
        rows = {r.id: r for r in s.scalars(select(Scan)).all()}
    assert rows["q"].status == "failed" and rows["r"].status == "failed"
    assert rows["r"].error_text == INTERRUPTED_TEXT and rows["r"].finished_at is not None
    assert rows["r"].phase == "bandit"  # phase kept so the UI can show where it stopped
    assert rows["d"].status == "done" and rows["d"].error_text is None


async def test_stop_waits_for_a_scan_that_reacts_to_the_token(sf, settings):
    finished = threading.Event()

    def cooperative(scan_id, session_factory, settings_, cancel):
        cancel.wait(5)
        finished.set()

    runner = JobRunner(sf, settings, run_fn=cooperative)
    await runner.start()
    await runner.enqueue("a")
    await _wait_for(lambda: runner.is_active("a"))
    await asyncio.sleep(0.05)
    await runner.stop()
    assert finished.is_set()  # stop() returned only after the scan thread ended


async def test_stop_does_not_start_queued_scans(sf, settings):
    rec = Recorder()
    runner = JobRunner(sf, settings, run_fn=rec)
    runner.shutdown_grace_s = 0.5
    await runner.start()
    await runner.enqueue("slow")
    await runner.enqueue("later")
    await asyncio.get_running_loop().run_in_executor(None, rec.started.wait, 5)
    rec.release.set()
    await runner.stop()
    assert [c[0] for c in rec.calls] == ["slow"]


async def test_worker_marks_the_scan_failed_when_run_scan_itself_raises(sf, settings):
    seen = []

    def boom(scan_id, *_):
        seen.append(scan_id)
        raise RuntimeError("kaboom")

    runner = JobRunner(sf, settings, run_fn=boom)
    await runner.start()  # (start() fails leftovers, so seed the rows afterwards)
    with sf() as s:
        s.add(Scan(id="boom", mode="full", status="running", phase="bandit", progress_pct=40))
        s.add(Scan(id="fine", mode="full", status="done", phase="done", progress_pct=100))
        s.commit()
    try:
        await runner.enqueue("boom")
        await runner.enqueue("fine")  # already finished: must be left alone
        await runner.enqueue("missing")  # no row at all: must not blow up the worker
        await _wait_for(lambda: seen == ["boom", "fine", "missing"] and not runner._live)
    finally:
        await runner.stop()
    with sf() as s:
        boom_row, fine_row = s.get(Scan, "boom"), s.get(Scan, "fine")
        events = s.scalars(select(ScanEvent).where(ScanEvent.scan_id == "boom")).all()
    assert boom_row.status == "failed" and boom_row.finished_at is not None
    assert boom_row.error_text == CRASHED_TEXT and boom_row.phase == "bandit"
    assert events[-1].level == "error" and "Upload the project again" in events[-1].message
    assert fine_row.status == "done" and fine_row.error_text is None


def test_job_kind_registry_reserves_scan():
    assert hooks.job_kinds() == ["scan"]
    with pytest.raises(ValueError):
        hooks.register_job_kind("scan", lambda key, ctx: None)
    hooks.register_job_kind("ai_run", lambda key, ctx: None)
    assert hooks.job_kinds() == ["scan", "ai_run"] and hooks.job_kind("nope") is None


async def test_jobs_run_fifo_sync_in_a_thread_and_async_on_the_loop(sf, settings):
    order, threads = [], {}

    def scan_fn(scan_id, session_factory, settings_, cancel):
        order.append(("scan", scan_id))

    def sync_job(key, ctx):
        threads["sync"] = threading.get_ident()
        assert (ctx.kind, ctx.key, ctx.session_factory) == ("sync_kind", key, sf)
        assert isinstance(ctx.cancel, CancelToken) and ctx.settings is settings
        order.append(("sync_kind", key))

    async def async_job(key, ctx):
        threads["async"] = threading.get_ident()
        order.append(("async_kind", key))

    hooks.register_job_kind("sync_kind", sync_job)
    hooks.register_job_kind("async_kind", async_job)
    runner = JobRunner(sf, settings, run_fn=scan_fn)
    await runner.start()
    try:
        await runner.enqueue("a")
        await runner.submit("async_kind", "k1")
        await runner.submit("sync_kind", "k2")
        await _wait_for(lambda: len(order) == 3)
    finally:
        await runner.stop()
    assert order == [("scan", "a"), ("async_kind", "k1"), ("sync_kind", "k2")]
    assert threads["async"] == threading.get_ident() != threads["sync"]


async def test_submit_refuses_unknown_kinds(sf, settings):
    runner = JobRunner(sf, settings, run_fn=Recorder())
    await runner.start()
    try:
        with pytest.raises(ValueError):
            await runner.submit("nope", "k")
    finally:
        await runner.stop()


async def test_busy_and_pending_describe_the_queue(sf, settings):
    rec = Recorder()

    async def quick(key, ctx):
        pass

    hooks.register_job_kind("ai_calibrate", quick)
    runner = JobRunner(sf, settings, run_fn=rec)
    await runner.start()
    try:
        assert runner.busy() is None and runner.pending() == []
        await runner.enqueue("slow")
        await asyncio.get_running_loop().run_in_executor(None, rec.started.wait, 5)
        await runner.submit("ai_calibrate", "ai:calibrate")
        assert runner.busy() == ("scan", "slow")
        assert runner.pending() == [("ai_calibrate", "ai:calibrate")]
        assert runner.is_active("ai:calibrate") is True
        rec.release.set()
        await _wait_for(lambda: runner.busy() is None and runner.pending() == [])
    finally:
        rec.release.set()
        await runner.stop()


async def test_a_failing_job_does_not_stop_the_worker(sf, settings):
    rec = Recorder()

    async def boom(key, ctx):
        raise RuntimeError("job fell over")

    hooks.register_job_kind("boom", boom)
    runner = JobRunner(sf, settings, run_fn=rec)
    await runner.start()
    try:
        await runner.submit("boom", "k")
        await runner.enqueue("after")
        await _wait_for(lambda: [c[0] for c in rec.calls] == ["after"])
    finally:
        await runner.stop()


async def test_job_tokens_are_keyed_by_job_key(sf, settings):
    reasons = []

    async def waits(key, ctx):
        while not ctx.cancel.is_set():
            await asyncio.sleep(0.01)
        reasons.append(ctx.cancel.reason)

    hooks.register_job_kind("ai_run", waits)
    runner = JobRunner(sf, settings, run_fn=Recorder())
    await runner.start()
    try:
        await runner.submit("ai_run", "ai:scan-1")
        await _wait_for(lambda: runner.busy() == ("ai_run", "ai:scan-1"))
        assert runner.request_cancel("ai:scan-1") is True  # what ai-cancel and DELETE do
        await _wait_for(lambda: reasons == [None])
        await runner.submit("ai_run", "ai:scan-2")
        await _wait_for(lambda: runner.busy() == ("ai_run", "ai:scan-2"))
    finally:
        await runner.stop()
    assert reasons == [None, SHUTDOWN]  # stop() reaches AI jobs too


async def test_a_hook_submitted_ai_job_runs_before_scans_already_waiting(sf, settings):
    rec, order = Recorder(), []

    async def ai_job(key, ctx):
        order.append(key)

    hooks.register_job_kind("ai_run", ai_job)
    runner = JobRunner(sf, settings, run_fn=rec)
    await runner.start()
    try:
        await runner.enqueue("slow")
        await asyncio.get_running_loop().run_in_executor(None, rec.started.wait, 5)
        await runner.enqueue("b")
        await hooks.submit_job("ai_run", hooks.ai_job_key("slow"))  # what ctx.submit does
        await runner.submit("ai_run", "ai:rerun-x")  # a re-run: plain FIFO
        assert runner.pending() == [("ai_run", "ai:slow"), ("scan", "b"), ("ai_run", "ai:rerun-x")]
        rec.release.set()
        await _wait_for(lambda: len(order) == 2)
    finally:
        rec.release.set()
        await runner.stop()
    assert order == ["ai:slow", "ai:rerun-x"] and [c[0] for c in rec.calls] == ["slow", "b"]
    with pytest.raises(RuntimeError):
        await hooks.submit_job("ai_run", "ai:late")  # stop() unbound the submitter


async def test_startup_hooks_run_after_mark_interrupted_in_order(sf, settings):
    with sf() as s:
        s.add(Scan(id="r", mode="full", status="running", phase="bandit", progress_pct=40))
        s.commit()
    seen = []

    def first(session_factory, settings_):
        with session_factory() as s:
            seen.append(("first", s.get(Scan, "r").status))

    def broken(session_factory, settings_):
        raise RuntimeError("sweep failed")

    def last(session_factory, settings_):
        seen.append(("last", settings_ is settings))

    hooks.register_on_startup("first", first)
    hooks.register_on_startup("broken", broken)
    hooks.register_on_startup("last", last)
    hooks.register_on_startup("first", first)  # idempotent by name
    rec = Recorder()
    runner = JobRunner(sf, settings, run_fn=rec)
    await runner.start()
    try:
        assert seen == [("first", "failed"), ("last", True)]
        await runner.enqueue("still-works")
        await _wait_for(lambda: len(rec.calls) == 1)
    finally:
        await runner.stop()


async def test_resubmitting_a_cancelled_key_gets_a_fresh_token(sf, settings):
    outcomes, gate = [], asyncio.Event()

    async def ai_job(key, ctx):
        while not ctx.cancel.is_set() and not gate.is_set():
            await asyncio.sleep(0.01)
        outcomes.append("cancelled" if ctx.cancel.is_set() else "completed")

    hooks.register_job_kind("ai_run", ai_job)
    runner = JobRunner(sf, settings, run_fn=Recorder())
    await runner.start()
    try:
        await runner.submit("ai_run", "ai:s1")
        await _wait_for(lambda: runner.busy() == ("ai_run", "ai:s1"))
        first = runner.token_for("ai:s1")
        assert runner.request_cancel("ai:s1") is True  # what ai-cancel does
        await _wait_for(lambda: outcomes == ["cancelled"])
        assert runner.is_active("ai:s1") is False and runner.request_cancel("ai:s1") is False
        assert not runner.token_for("ai:s1").is_set()  # detached: stores nothing
        assert runner.is_active("ai:s1") is False
        await runner.submit("ai_run", "ai:s1")  # Re-run AI
        await _wait_for(lambda: runner.busy() == ("ai_run", "ai:s1"))
        second = runner.token_for("ai:s1")
        assert second is not first and not second.is_set()
        gate.set()
        await _wait_for(lambda: outcomes == ["cancelled", "completed"])
    finally:
        gate.set()
        await runner.stop()


async def test_a_resubmit_while_the_cancelled_job_waits_is_not_cancelled(sf, settings):
    rec, seen = Recorder(), []

    async def ai_job(key, ctx):
        seen.append(ctx.cancel.is_set())

    hooks.register_job_kind("ai_run", ai_job)
    runner = JobRunner(sf, settings, run_fn=rec)
    await runner.start()
    try:
        await runner.enqueue("slow")  # holds the worker
        await asyncio.get_running_loop().run_in_executor(None, rec.started.wait, 5)
        await runner.submit("ai_run", "ai:s1")
        assert runner.request_cancel("ai:s1") is True  # Stop AI while it is queued
        await runner.submit("ai_run", "ai:s1")  # Re-run AI straight away
        newest = runner.token_for("ai:s1")
        assert not newest.is_set() and runner.is_active("ai:s1")
        rec.release.set()
        await _wait_for(lambda: len(seen) == 2)
        assert seen == [True, False]  # the old instance sees its cancel, the new one does not
        assert runner.is_active("ai:s1") is False
    finally:
        rec.release.set()
        await runner.stop()


def _running_with_a_finding(sf, scan_id: str) -> None:
    with sf() as s:
        s.add(Scan(id=scan_id, mode="full", status="running", phase="semgrep", progress_pct=50))
        s.flush()
        s.add(
            Finding(
                scan_id=scan_id,
                fingerprint=f"2:{scan_id}",
                category="injection",
                title="t",
                severity="high",
                confidence="high",
                source_tool="bandit",
                rule_id="B608",
                status="open",
            )
        )
        s.commit()


def _findings(sf, scan_id: str) -> list[Finding]:
    with sf() as s:
        return list(s.scalars(select(Finding).where(Finding.scan_id == scan_id)))


def test_mark_interrupted_deletes_partial_findings(sf, settings):  # R42
    _running_with_a_finding(sf, "a")
    assert JobRunner(sf, settings).mark_interrupted() == 1
    with sf() as s:
        assert s.get(Scan, "a").status == "failed"
    assert _findings(sf, "a") == []


def test_a_crashed_run_deletes_partial_findings_but_not_a_done_scans(sf, settings):  # R42
    _running_with_a_finding(sf, "b")
    _running_with_a_finding(sf, "c")
    with sf() as s:
        s.get(Scan, "c").status = "done"
        s.commit()
    runner = JobRunner(sf, settings)
    runner._mark_crashed("b")
    runner._mark_crashed("c")  # finished: untouched
    assert _findings(sf, "b") == [] and len(_findings(sf, "c")) == 1


def _running_with_routes(sf, scan_id: str) -> None:
    with sf() as s:
        s.add(
            Scan(
                id=scan_id,
                mode="full",
                status="running",
                phase="analyzers",
                progress_pct=80,
                routes_json='{"version": 1}',
            )
        )
        s.commit()


def _routes_json(sf, scan_id: str) -> str:
    with sf() as s:
        return s.get(Scan, scan_id).routes_json


def test_interrupted_and_crashed_scans_lose_their_routes_document(sf, settings):  # M3 §7.6
    rec = Recorder()
    _running_with_routes(sf, "r1")
    JobRunner(sf, settings, run_fn=rec).mark_interrupted()
    assert _routes_json(sf, "r1") == "[]"
    _running_with_routes(sf, "r2")
    JobRunner(sf, settings, run_fn=rec)._mark_crashed("r2")
    assert _routes_json(sf, "r2") == "[]"
