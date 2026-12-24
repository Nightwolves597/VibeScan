"""After-summary hook registry, post-inventory steps, plugin loading and the job-submission seam.

Hooks run after the scan is already `done` ("results first, AI fills in"), on the application
event loop, one at a time in registration order, each isolated from the others. `hooks.py` never
imports `pipeline.py` or `runner.py`: the runner binds the loop and its `submit` here instead.

Post-inventory steps (contract R74) are different: they run synchronously in the scan thread,
right after the inventory, and the keys they return land in the scan's summary.
"""

import asyncio
import concurrent.futures
import importlib
import inspect
import json
import logging
import time
import types
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass
from functools import partial
from pathlib import Path
from typing import Any, Literal

from sqlalchemy.orm import Session, sessionmaker

from app.capabilities import Capabilities, load_capabilities
from app.config import Settings
from app.db.models import AI_OPTIONS_OFF, Scan
from app.db.settings_store import read_settings
from app.findings.rescore import rescore_summary
from app.findings.schema import FindingDraft
from app.findings.store import PersistResult, persist_drafts
from app.intake.inventory import FileInfo
from app.jobs.cancel import SHUTDOWN, CancelToken, ScanCancelled
from app.jobs.events import ScanEvents

log = logging.getLogger("vibescan.hooks")

HookStatus = Literal["ok", "failed", "cancelled", "skipped"]
StepStatus = Literal["ok", "failed", "overrun"]  # post-inventory steps
HOOK_SHUTDOWN_GRACE_S = 4.0  # < JobRunner.shutdown_grace_s (5.0)
HOOK_ERROR_MAX = 300
PLUGIN_MODULES: tuple[str, ...] = ("app.ai.plugin", "app.network.plugin", "app.email.plugin")
WAIT_SLICE_S = 0.25
LOOP_UNAVAILABLE = "event loop unavailable"

SCAN_KIND = "scan"  # built in; register_job_kind refuses it

POST_INVENTORY_DEADLINE_S = 3.0
RESERVED_SUMMARY_KEYS = frozenset(
    {
        "risk",
        "grade",
        "incomplete",
        "by_severity",
        "by_category",
        "total",
        "top",
        "coverage",
        "coverage_reasons",
        "scanner_errors",
        "scanner",
        "ai",
        "by_tool",
        "corroborated",
        "languages",
        "files_scanned",
        "carry",
        "by_status",
        "routes",
        "network",
        "email",
    }
)
INVENTORY_PHASE = "inventory"

_AI_KEY_PREFIX = "ai:"
_AI_RUN_KIND = "ai_run"


@dataclass(frozen=True)
class HookContext:
    scan_id: str
    session_factory: sessionmaker[Session]
    cancel: CancelToken  # the scan's token (set: hooks skipped / stop)
    events: ScanEvents  # log-only: ScanEvents(sf, scan_id, touch_scan=False)
    settings: Settings  # settings.model_copy() when hooks start
    app_settings: dict[str, Any]  # read_settings(session_factory) when hooks start
    capabilities: Capabilities
    workspace_src: Path | None  # <workspace>/src if it is a directory, else None
    mode: str  # "full" | "targeted"
    categories: list[str] | None  # None for full
    ai_options: dict[str, bool]  # json.loads(scans.ai_options_json)
    rescore: Callable[[dict | None], dict]  # partial(rescore_summary, sf, scan_id)
    persist: Callable[[list[FindingDraft]], PersistResult]  # partial(persist_drafts, sf, scan_id)
    submit: Callable[[str, str], Awaitable[None]]  # submit_job: priority queueing


@dataclass(frozen=True)
class JobContext:
    kind: str
    key: str
    session_factory: sessionmaker[Session]
    settings: Settings
    cancel: CancelToken  # runner.token_for(key)


@dataclass(frozen=True)
class PostInventoryContext:
    scan_id: str
    src: Path  # Workspace.src (read-only tree)
    files: Sequence[FileInfo]  # build_inventory() output, skipped rows included
    check: Callable[[], None]  # raises ScanCancelled when the scan's token is set
    events: ScanEvents  # the scan's own instance (touch_scan=True)
    deadline_s: float = POST_INVENTORY_DEADLINE_S


PostInventoryStep = Callable[[PostInventoryContext], Mapping[str, object]]
AfterSummaryHook = Callable[[HookContext], Awaitable[None]]
JobFn = Callable[[str, JobContext], None] | Callable[[str, JobContext], Awaitable[None]]
StartupHook = Callable[[sessionmaker[Session], Settings], None]

_hooks: dict[str, AfterSummaryHook] = {}  # insertion order = registration order
_job_kinds: dict[str, JobFn] = {}
_owning: set[str] = set()  # job kinds whose key is a scan id they own (R62)
_startup_hooks: dict[str, StartupHook] = {}
_post_inventory: dict[str, tuple[PostInventoryStep, tuple[str, ...]]] = {}  # registration order
_app_loop: asyncio.AbstractEventLoop | None = None
_submitter: Callable[..., Awaitable[None]] | None = None


# -- registry ----------------------------------------------------------------------------------


def register_after_summary(name: str, fn: AfterSummaryHook) -> None:
    """Register `fn` under `name`; re-registering replaces it and keeps its position."""
    if not inspect.iscoroutinefunction(fn):
        raise TypeError(f"after-summary hook {name!r} must be an async function")
    _hooks[name] = fn


def registered() -> list[str]:
    return list(_hooks)


def clear_hooks() -> None:
    """Tests only: empty the hook, job-kind (and scan-owning), startup and post-inventory
    registries."""
    _hooks.clear()
    _job_kinds.clear()
    _owning.clear()
    _startup_hooks.clear()
    _post_inventory.clear()


def register_job_kind(kind: str, fn: JobFn, *, owns_scan: bool = False) -> None:
    """Register the function that runs jobs of `kind`; re-registering replaces it (and its flag).

    An `owns_scan` kind's key is the id of the scan row it runs: the runner marks that row failed
    when `fn` raises, and `job_scan_id` maps the key to itself.
    """
    if kind == SCAN_KIND:
        raise ValueError(f"job kind {SCAN_KIND!r} is built in")
    _job_kinds[kind] = fn
    if owns_scan:
        _owning.add(kind)
    else:
        _owning.discard(kind)


def owns_scan(kind: str) -> bool:
    """True for the built-in `scan` and every kind registered with `owns_scan=True`."""
    return kind == SCAN_KIND or kind in _owning


def job_kind(kind: str) -> JobFn | None:
    return _job_kinds.get(kind)


def job_kinds() -> list[str]:
    """Every submittable kind: the built-in `scan` first, then the registered ones."""
    return [SCAN_KIND, *_job_kinds]


def register_on_startup(name: str, fn: StartupHook) -> None:
    """Register a hook the runner calls on start; idempotent by name, keeps its position."""
    _startup_hooks[name] = fn


def startup_hooks() -> list[tuple[str, StartupHook]]:
    return list(_startup_hooks.items())


def register_post_inventory(name: str, fn: PostInventoryStep, *, keys: tuple[str, ...]) -> None:
    """Register a post-inventory step that may contribute `keys` to the scan summary.

    Empty `keys` or a key the summary already owns (RESERVED_SUMMARY_KEYS) -> ValueError.
    Re-registering a name replaces it and keeps its position.
    """
    keys = tuple(keys)
    if not keys:
        raise ValueError(f"post-inventory step {name!r} must declare at least one summary key")
    reserved = sorted(k for k in keys if k in RESERVED_SUMMARY_KEYS)
    if reserved:
        raise ValueError(f"post-inventory step {name!r} uses reserved summary keys: {reserved}")
    _post_inventory[name] = (fn, keys)


def post_inventory_steps() -> list[str]:
    return list(_post_inventory)


# -- loop and job submission -------------------------------------------------------------------


def set_app_loop(loop: asyncio.AbstractEventLoop | None) -> None:
    global _app_loop
    _app_loop = loop


def app_loop() -> asyncio.AbstractEventLoop | None:
    return _app_loop


def set_job_submitter(fn: Callable[..., Awaitable[None]] | None) -> None:
    global _submitter
    _submitter = fn


def job_submitter() -> Callable[..., Awaitable[None]] | None:
    return _submitter


async def submit_job(kind: str, key: str) -> None:
    """Queue a job through the bound runner, ahead of scans still waiting."""
    if _submitter is None:
        raise RuntimeError("no job runner")
    await _submitter(kind, key, priority=True)


def ai_job_key(scan_id: str) -> str:
    return _AI_KEY_PREFIX + scan_id


def job_scan_id(kind: str, key: str) -> str | None:
    """The scan behind a job: `scan` and scan-owning kinds -> the key, `ai_run` -> the id in
    `ai:<scan_id>`, anything else -> None."""
    if owns_scan(kind):
        return key
    if kind == _AI_RUN_KIND and key.startswith(_AI_KEY_PREFIX):
        return key[len(_AI_KEY_PREFIX) :]
    return None


# -- context -----------------------------------------------------------------------------------


def _parse_ai_options(raw: str | None) -> dict[str, bool]:
    try:
        value = json.loads(raw or AI_OPTIONS_OFF)
    except ValueError:
        value = None
    if not isinstance(value, dict):
        value = json.loads(AI_OPTIONS_OFF)
    return value


def build_context(
    session_factory: sessionmaker[Session],
    scan_id: str,
    settings: Settings,
    cancel: CancelToken,
    *,
    capabilities: Capabilities | None = None,
) -> HookContext | None:
    """The hooks' view of a scan; None when the scan row is gone."""
    with session_factory() as s:
        scan = s.get(Scan, scan_id)
        if scan is None:
            return None
        mode = scan.mode
        categories = None if mode == "full" else list(json.loads(scan.categories_json))
        workspace_path = scan.workspace_path
        ai_options = _parse_ai_options(scan.ai_options_json)
    src = Path(workspace_path) / "src" if workspace_path else None
    caps = (
        capabilities if capabilities is not None else load_capabilities(settings.capabilities_path)
    )
    return HookContext(
        scan_id=scan_id,
        session_factory=session_factory,
        cancel=cancel,
        events=ScanEvents(session_factory, scan_id, touch_scan=False),
        settings=settings.model_copy(),
        app_settings=read_settings(session_factory),
        capabilities=caps,
        workspace_src=src if src is not None and src.is_dir() else None,
        mode=mode,
        categories=categories,
        ai_options=ai_options,
        rescore=partial(rescore_summary, session_factory, scan_id),
        persist=partial(persist_drafts, session_factory, scan_id),
        submit=submit_job,
    )


# -- running -----------------------------------------------------------------------------------


def _record(status: HookStatus | StepStatus, duration_s: float, error: str | None) -> dict:
    return {"status": status, "duration_s": round(duration_s, 2), "error": error}


async def run_after_summary(
    ctx: HookContext, *, records: dict[str, dict] | None = None
) -> dict[str, HookStatus]:
    """Run every registered hook in order with error isolation; returns name -> status.

    A token already set when a hook is about to start skips it and every later hook. A hook
    raising `ScanCancelled` ends the run (later hooks are skipped); any other `Exception` is
    recorded as `failed` with a warn event and the next hook runs. Each finished hook's record
    lands in `records` at once; the `hooks` diagnostic is written once at the end.
    """
    items = list(_hooks.items())
    if not items:
        return {}
    recs: dict[str, dict] = records if records is not None else {}
    stop = False
    for name, fn in items:
        if stop or ctx.cancel.is_set():
            stop = True
            recs[name] = _record("skipped", 0.0, None)
            continue
        started = time.monotonic()
        try:
            await fn(ctx)
        except ScanCancelled:
            recs[name] = _record("cancelled", time.monotonic() - started, None)
            stop = True
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            err = f"{type(exc).__name__}: {exc}"[:HOOK_ERROR_MAX]
            log.exception("after-summary hook %s failed for scan %s", name, ctx.scan_id)
            recs[name] = _record("failed", time.monotonic() - started, err)
            await asyncio.to_thread(
                ctx.events.log,
                ctx.events.phase or "summary",
                f"{name} failed: {err}",
                level="warn",
            )
        else:
            recs[name] = _record("ok", time.monotonic() - started, None)
    await asyncio.to_thread(ctx.events.diagnostic, "hooks", {n: recs[n] for n, _ in items})
    return {n: recs[n]["status"] for n, _ in items}


def run_post_inventory(ctx: PostInventoryContext) -> dict[str, object]:
    """Run every post-inventory step in order in the calling (scan) thread; returns the summary
    keys to merge.

    `ScanCancelled` propagates. Any other exception marks the step `failed` with one warn event;
    a step that returns after `ctx.deadline_s` is `overrun` and its keys are dropped; undeclared
    keys are dropped. One `inventory_steps` diagnostic when at least one step is registered.
    """
    items = list(_post_inventory.items())
    if not items:
        return {}
    merged: dict[str, object] = {}
    records: dict[str, dict] = {}
    for name, (fn, keys) in items:
        ctx.check()
        started = time.monotonic()
        try:
            result = fn(ctx)
            if not isinstance(result, Mapping):
                raise TypeError(f"returned {type(result).__name__}, not a mapping")
        except ScanCancelled:
            raise
        except Exception as exc:
            err = f"{type(exc).__name__}: {exc}"[:HOOK_ERROR_MAX]
            log.exception("post-inventory step %s failed for scan %s", name, ctx.scan_id)
            records[name] = _record("failed", time.monotonic() - started, err)
            ctx.events.log(INVENTORY_PHASE, f"{name} failed: {err}"[:HOOK_ERROR_MAX], level="warn")
            continue
        duration = time.monotonic() - started
        if duration > ctx.deadline_s:
            records[name] = _record("overrun", duration, None)
            ctx.events.log(
                INVENTORY_PHASE,
                f"{name} took too long ({duration:.1f} s); its results were dropped",
                level="warn",
            )
            continue
        undeclared = sorted(str(k) for k in result if k not in keys)
        if undeclared:
            log.warning("post-inventory step %s returned undeclared keys %s", name, undeclared)
        merged.update({k: v for k, v in result.items() if k in keys})
        records[name] = _record("ok", duration, None)
    ctx.events.diagnostic("inventory_steps", records)
    return merged


def _unavailable(ctx: HookContext, names: list[str]) -> dict[str, HookStatus]:
    """The bound loop is closing: every hook failed, the scan stays done."""
    ctx.events.log(ctx.events.phase or "summary", f"hooks failed: {LOOP_UNAVAILABLE}", level="warn")
    ctx.events.diagnostic("hooks", {n: _record("failed", 0.0, LOOP_UNAVAILABLE) for n in names})
    return dict.fromkeys(names, "failed")


def _cut_short(
    ctx: HookContext, names: list[str], records: dict[str, dict]
) -> dict[str, HookStatus]:
    """Shutdown ran past the grace: hooks that had not finished are `cancelled`."""
    done = dict(records)
    final = {n: done.get(n) or _record("cancelled", 0.0, None) for n in names}
    ctx.events.diagnostic("hooks", final)
    return {n: final[n]["status"] for n in names}


def run_after_summary_sync(
    ctx: HookContext, *, shutdown_grace_s: float = HOOK_SHUTDOWN_GRACE_S
) -> dict[str, HookStatus]:
    """Run the hooks from the scan thread: on the bound app loop, else via `asyncio.run`."""
    names = registered()
    if not names:
        return {}
    loop = _app_loop
    if loop is None or loop.is_closed() or not loop.is_running():
        return asyncio.run(run_after_summary(ctx))
    try:
        on_loop_thread = asyncio.get_running_loop() is loop
    except RuntimeError:
        on_loop_thread = False
    if on_loop_thread:
        raise RuntimeError("run_after_summary_sync would deadlock on the app loop's own thread")
    records: dict[str, dict] = {}
    coro = run_after_summary(ctx, records=records)
    try:
        fut = asyncio.run_coroutine_threadsafe(coro, loop)
    except RuntimeError:
        coro.close()
        return _unavailable(ctx, names)
    shutdown_since: float | None = None
    while True:
        try:
            return fut.result(timeout=WAIT_SLICE_S)
        except concurrent.futures.CancelledError:
            return _cut_short(ctx, names, records)  # the loop itself is going away
        except concurrent.futures.TimeoutError:
            pass
        if ctx.cancel.reason != SHUTDOWN:
            continue
        now = time.monotonic()
        if shutdown_since is None:
            shutdown_since = now
        elif now - shutdown_since > shutdown_grace_s:
            fut.cancel()
            return _cut_short(ctx, names, records)


# -- plugins -----------------------------------------------------------------------------------


def import_optional(module: str) -> types.ModuleType | None:
    """Import `module`; None when it, or one of its parent packages, does not exist.

    Any other failure (a broken module, a missing dependency of it) propagates: it is loud.
    """
    try:
        return importlib.import_module(module)
    except ModuleNotFoundError as exc:
        missing = exc.name or ""
        if module == missing or module.startswith(missing + "."):
            return None
        raise


def load_plugins(modules: Sequence[str] | None = None) -> list[str]:
    """Import each plugin module and call its `register()`; returns the names loaded."""
    loaded: list[str] = []
    for name in PLUGIN_MODULES if modules is None else modules:
        try:
            module = import_optional(name)
            if module is None:
                continue
            module.register()
        except Exception:
            log.exception("plugin %s failed to load", name)
            raise
        loaded.append(name)
    return loaded
