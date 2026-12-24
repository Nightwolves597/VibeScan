import asyncio
import json
import threading

import pytest
from sqlalchemy import select

from app.capabilities import Capabilities
from app.db.models import Scan, ScanEvent
from app.db.session import SessionFactory, init_db, make_engine
from app.findings.rescore import rescore_summary
from app.findings.schema import FindingDraft
from app.jobs import hooks
from app.jobs.cancel import SHUTDOWN, CancelToken, ScanCancelled

SUMMARY = {
    "coverage": {"injection": "ran"},
    "scanner_errors": [],
    "scanner": {},
    "ai": {},
    "files_scanned": 3,
    "coverage_reasons": {},
}


@pytest.fixture
def sf(settings):
    settings.ensure_dirs()
    engine = make_engine(settings.db_path)
    init_db(engine)
    factory = SessionFactory(engine)
    with factory() as s:
        s.add(
            Scan(
                id="s1",
                mode="full",
                status="running",
                phase="summary",
                progress_pct=80,
                summary_json=json.dumps(SUMMARY),
            )
        )
        s.commit()
    yield factory
    engine.dispose()


def _ctx(sf, settings, cancel=None, scan_id="s1"):
    return hooks.build_context(
        sf,
        scan_id,
        settings,
        cancel or CancelToken(),
        capabilities=Capabilities(bandit_available=True),
    )


def _draft(**kw):
    base = dict(
        category="injection",
        title="SQL",
        severity="high",
        confidence="high",
        cwe="CWE-89",
        owasp="A03:2021",
        file="app.py",
        line_start=3,
        line_end=3,
        snippet="cur.execute(q)",
        context=["cur.execute(q)"],
        evidence={"tool": "bandit"},
        remediation="Use parameters.",
        source_tool="bandit",
        rule_id="B608",
        severity_static="high",
    )
    return FindingDraft(**{**base, **kw})


def _diag(sf):
    with sf() as s:
        return json.loads(s.get(Scan, "s1").diagnostics_json)


def test_register_refuses_sync_functions():
    with pytest.raises(TypeError):
        hooks.register_after_summary("sync", lambda ctx: None)


def test_scan_cancelled_lives_in_cancel_and_is_re_exported():
    from app.jobs.pipeline import ScanCancelled as from_pipeline

    assert from_pipeline is ScanCancelled


async def test_reregistering_a_name_replaces_it_in_place(sf, settings):
    calls = []

    async def a(ctx):
        calls.append("a")

    async def b(ctx):
        calls.append("b")

    async def a2(ctx):
        calls.append("a2")

    hooks.register_after_summary("a", a)
    hooks.register_after_summary("b", b)
    hooks.register_after_summary("a", a2)
    assert hooks.registered() == ["a", "b"]
    assert await hooks.run_after_summary(_ctx(sf, settings)) == {"a": "ok", "b": "ok"}
    assert calls == ["a2", "b"]


async def test_a_failing_hook_is_isolated_and_recorded(sf, settings):
    ran = []

    async def boom(ctx):
        raise RuntimeError("model fell over")

    async def after(ctx):
        ran.append("after")

    hooks.register_after_summary("boom", boom)
    hooks.register_after_summary("after", after)
    assert await hooks.run_after_summary(_ctx(sf, settings)) == {"boom": "failed", "after": "ok"}
    assert ran == ["after"]
    with sf() as s:
        warn = s.scalars(select(ScanEvent).where(ScanEvent.level == "warn")).one()
    assert (warn.phase, warn.message) == ("summary", "boom failed: RuntimeError: model fell over")
    diag = _diag(sf)["hooks"]
    assert (diag["boom"]["status"], diag["boom"]["error"]) == (
        "failed",
        "RuntimeError: model fell over",
    )
    assert (diag["after"]["status"], diag["after"]["error"]) == ("ok", None)
    assert isinstance(diag["after"]["duration_s"], float)


async def test_scan_cancelled_stops_the_remaining_hooks(sf, settings):
    async def first(ctx):
        raise ScanCancelled()

    async def second(ctx):
        raise AssertionError("must not run")

    hooks.register_after_summary("first", first)
    hooks.register_after_summary("second", second)
    assert await hooks.run_after_summary(_ctx(sf, settings)) == {
        "first": "cancelled",
        "second": "skipped",
    }


async def test_a_set_token_skips_every_hook(sf, settings):
    async def never(ctx):
        raise AssertionError("must not run")

    hooks.register_after_summary("never", never)
    cancel = CancelToken()
    cancel.set()
    assert await hooks.run_after_summary(_ctx(sf, settings, cancel)) == {"never": "skipped"}
    assert _diag(sf)["hooks"]["never"]["status"] == "skipped"


def test_no_hooks_returns_empty_and_writes_nothing(sf, settings):
    assert hooks.run_after_summary_sync(_ctx(sf, settings)) == {}
    assert _diag(sf) == {}


def test_build_context_reads_the_scan_row(sf, settings, tmp_path):
    (tmp_path / "ws" / "src").mkdir(parents=True)
    with sf() as s:
        s.add(
            Scan(
                id="t1",
                mode="targeted",
                categories_json='["injection"]',
                ai_options_json='{"triage": true, "review": false}',
                workspace_path=str(tmp_path / "ws"),
            )
        )
        s.commit()
    ctx = _ctx(sf, settings, scan_id="t1")
    assert (ctx.mode, ctx.categories, ctx.ai_options) == (
        "targeted",
        ["injection"],
        {"triage": True, "review": False},
    )
    assert ctx.workspace_src == tmp_path / "ws" / "src"
    assert ctx.events.touch_scan is False and ctx.submit is hooks.submit_job
    assert ctx.app_settings["ai_time_budget_min"] == 10
    assert ctx.settings == settings and ctx.settings is not settings
    full = _ctx(sf, settings)
    assert (full.categories, full.workspace_src, full.ai_options) == (
        None,
        None,
        {"triage": False, "review": False},
    )
    assert _ctx(sf, settings, scan_id="ghost") is None


def test_job_keys_and_their_scans():
    assert hooks.ai_job_key("0199ab") == "ai:0199ab"
    assert hooks.job_scan_id("scan", "0199ab") == "0199ab"
    assert hooks.job_scan_id("ai_run", "ai:0199ab") == "0199ab"
    assert hooks.job_scan_id("ai_calibrate", "ai:calibrate") is None


async def test_submit_without_a_runner_fails_the_hook_not_the_scan(sf, settings):
    async def queue_ai(ctx):
        await ctx.submit("ai_run", hooks.ai_job_key(ctx.scan_id))

    hooks.register_after_summary("queue_ai", queue_ai)
    assert await hooks.run_after_summary(_ctx(sf, settings)) == {"queue_ai": "failed"}
    assert _diag(sf)["hooks"]["queue_ai"]["error"] == "RuntimeError: no job runner"
    with sf() as s:
        assert s.get(Scan, "s1").phase == "summary"  # a log-only context never moves the phase


def test_ctx_persist_and_rescore_round_trip(sf, settings):
    ctx = _ctx(sf, settings)
    result = ctx.persist([_draft(), _draft()])  # identical drafts: the second is merged
    assert len(result.inserted) == 1 and result.merged == 1
    assert (result.inserted[0].severity, result.inserted[0].rule_id) == ("high", "B608")
    again = ctx.persist([_draft()])  # already stored in this scan
    assert again.inserted == [] and again.merged == 1
    new = ctx.rescore({"status": "done"})
    assert (new["total"], new["by_severity"]["high"], new["ai"]) == (1, 1, {"status": "done"})
    assert new["grade"] is not None and new["files_scanned"] == 3 and new["by_status"]["open"] == 1
    with sf() as s:
        assert json.loads(s.get(Scan, "s1").summary_json) == new
    assert ctx.rescore(None)["ai"] == {"status": "done"}


def test_rescore_without_a_summary_is_a_noop(sf):
    with sf() as s:
        s.add(Scan(id="empty", mode="full"))
        s.commit()
    assert rescore_summary(sf, "empty", {"status": "done"}) == {}
    assert rescore_summary(sf, "ghost") == {}
    with sf() as s:
        assert s.get(Scan, "empty").summary_json == "{}"


async def test_sync_wrapper_runs_hooks_on_the_bound_loop(sf, settings):
    seen = []

    async def probe(ctx):
        seen.append(threading.get_ident())

    hooks.register_after_summary("probe", probe)
    hooks.set_app_loop(asyncio.get_running_loop())
    ctx = _ctx(sf, settings)
    assert await asyncio.to_thread(hooks.run_after_summary_sync, ctx) == {"probe": "ok"}
    assert seen == [threading.get_ident()]  # the loop's thread, not the worker thread


async def test_sync_wrapper_refuses_the_loop_thread(sf, settings):
    async def probe(ctx):
        pass

    hooks.register_after_summary("probe", probe)
    hooks.set_app_loop(asyncio.get_running_loop())
    with pytest.raises(RuntimeError):
        hooks.run_after_summary_sync(_ctx(sf, settings))


def test_sync_wrapper_without_a_loop_uses_asyncio_run(sf, settings):
    seen = []

    async def probe(ctx):
        seen.append(threading.get_ident())

    hooks.register_after_summary("probe", probe)
    assert hooks.run_after_summary_sync(_ctx(sf, settings)) == {"probe": "ok"}
    assert seen == [threading.get_ident()]


def test_a_closed_bound_loop_falls_back_to_asyncio_run(sf, settings):
    loop = asyncio.new_event_loop()
    loop.close()
    hooks.set_app_loop(loop)

    async def probe(ctx):
        pass

    hooks.register_after_summary("probe", probe)
    assert hooks.run_after_summary_sync(_ctx(sf, settings)) == {"probe": "ok"}


async def test_shutdown_cancels_a_stuck_hook_after_the_grace(sf, settings):
    started = threading.Event()

    async def stuck(ctx):
        started.set()
        await asyncio.sleep(30)

    hooks.register_after_summary("stuck", stuck)
    loop = asyncio.get_running_loop()
    hooks.set_app_loop(loop)
    cancel = CancelToken()
    ctx = _ctx(sf, settings, cancel)
    task = asyncio.ensure_future(
        asyncio.to_thread(hooks.run_after_summary_sync, ctx, shutdown_grace_s=0.3)
    )
    await asyncio.to_thread(started.wait, 5)
    cancel.set(SHUTDOWN)
    t0 = loop.time()
    assert await task == {"stuck": "cancelled"}
    assert loop.time() - t0 < 3
    assert _diag(sf)["hooks"]["stuck"] == {"status": "cancelled", "duration_s": 0.0, "error": None}


def test_load_plugins_skips_missing_modules_and_raises_on_broken_ones(tmp_path, monkeypatch):
    pkg = tmp_path / "vs_fn03_plugins"
    pkg.mkdir()
    (pkg / "__init__.py").write_text("")
    (pkg / "good.py").write_text(
        "from app.jobs import hooks\n\n\nasync def h(ctx):\n    pass\n\n\n"
        "def register():\n    hooks.register_after_summary('good', h)\n"
    )
    (pkg / "broken.py").write_text("import vs_fn03_does_not_exist\n")
    monkeypatch.syspath_prepend(str(tmp_path))
    assert hooks.load_plugins(("vs_fn03_absent.plugin", "vs_fn03_plugins.missing")) == []
    assert hooks.load_plugins(("vs_fn03_plugins.good",)) == ["vs_fn03_plugins.good"]
    assert hooks.registered() == ["good"]
    with pytest.raises(ModuleNotFoundError):
        hooks.load_plugins(("vs_fn03_plugins.broken",))
