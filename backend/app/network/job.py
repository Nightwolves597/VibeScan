"""The `network_scan` job (spec §9.3, §9.4): claim, plan, phases, findings, summary.

Async, on the application loop; every database call goes through `asyncio.to_thread`. The scan
row is claimed with a conditional UPDATE (R86); the phases run inside one egress session whose
ledger writes every connection as an `egress` event. Cancel, the kill switch and a shutdown end
the scan with its findings deleted; any other exception propagates to the runner, whose
`owns_scan` crash path records it (R62).
"""

import asyncio
import contextlib
import json
import logging
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field, fields
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import delete, select, update

from app import netpolicy
from app.db.models import Finding, Scan, ScanEvent, utcnow
from app.db.settings_store import read_settings
from app.errors import ApiError
from app.findings.scoring import compute_summary, grade_for
from app.findings.statuses import OPEN_STATUSES, count_by_status
from app.findings.store import persist_subject_drafts
from app.jobs.cancel import SHUTDOWN, ScanCancelled
from app.jobs.events import ProgressBand, ScanEvents
from app.jobs.hooks import JobContext
from app.netpolicy import EgressDenied
from app.network import carry, gate, ratelimit, summary, transport
from app.network.consoles import run_http
from app.network.conversations import run_services
from app.network.local import LocalView, local_view
from app.network.mapper import MapContext, map_rate_limit, map_target
from app.network.observations import NetScanPlan, PhaseResult, ScanObs
from app.network.plan import PIN_MAX_AGE_S, build_plan
from app.network.ratelimit import run_ratelimit
from app.network.rules import RESOLVING_PHASES
from app.network.tcp_scan import new_obs, run_ports
from app.network.tls_check import local_tls, run_tls
from app.network.transport import EgressTotals, NetTransport

log = logging.getLogger("vibescan.network.job")

NET_INTERRUPTED_TEXT = "The server stopped while this check was running. Start the check again."
STOPPED_TEXT = "Stopped by you"
KILLED_TEXT = "Network checks were turned off"
OFF_TEXT = "Network checks are turned off in Settings"
HARD_OFF_TEXT = "Network checks are turned off on this computer"
OFF_HINT = "Turn on Allow network checks under Settings → Network checks"
HARD_OFF_HINT = "VIBESCAN_NETWORK_OFF is set; ask whoever set up this computer"
TARGET_CHANGED_TEXT = "The address of {host} moved from {old} to {new}; check it again"
TARGET_CHANGED_CODE = "target_changed"
MOVED_TEXT = "The address of {host} moved from {old} to {new}; checking {new}"
UNRESOLVED_TEXT = "This computer cannot find {host}"
UNRESOLVED_HINT = "Check the name or use its IP address"
TIME_LIMIT_TEXT = "Time limit reached; the remaining checks were skipped"
CAP_TEXT = "Connection limit reached; the remaining checks were skipped"
PROGRESS_TICK_S = 0.5

_STOP_REASONS = {"wall_exceeded": "time_limit", "cap_reached": "cap_reached"}
_STOP_TEXTS = {"time_limit": TIME_LIMIT_TEXT, "cap_reached": CAP_TEXT}
_ENDING_CODES = ("cancelled", "killed")
_REASON_WORDS = {
    "probe_off": "turned off for this check",
    "no_http_service": "no web service answered",
    "no_login_page": "no login page found",
    "target_unreachable": "the device did not answer",
    "cap_reached": "connection limit reached",
    "time_limit": "time limit reached",
    "tls_probe_limited": "old TLS versions could not be tested on this computer",
    "server_errors": "stopped because the server returned errors",
}
_START_TEXTS = {
    "net_ports": "Checking ports on {where}",
    "net_services": "Identifying the services on {where}",
    "net_http": "Loading the web pages on {where}",
    "net_tls": "Checking TLS on {where}",
    "net_ratelimit": "Checking the login rate limit on {where}",
}
_BANDS = {name: (lo, hi) for name, lo, hi in summary.PHASES}

Phase = Callable[..., Awaitable[PhaseResult]]


class _Ended(Exception):
    """The scan has been finished (failed) by the job itself; nothing more to do."""


class _Stop(Exception):
    """Cancel, kill switch or shutdown: `code` is `cancelled` or `killed`."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


@dataclass
class _Run:
    key: str
    ctx: JobContext
    events: ScanEvents
    target: dict[str, Any]
    phase: str = "queued"
    timings: dict[str, float] = field(default_factory=dict)
    totals: list[EgressTotals] = field(default_factory=list)
    diagnostics: dict[str, Any] = field(default_factory=dict)
    app_settings: dict[str, Any] = field(default_factory=dict)

    @property
    def sf(self):
        return self.ctx.session_factory


# ---- database helpers (each runs in a thread) ---------------------------------------------------


def _claim(sf, key: str) -> dict[str, Any] | None:
    """R86: queued -> running, or None when the scan is gone or no longer queued."""
    with sf() as s:
        claimed = s.execute(
            update(Scan)
            .where(Scan.id == key, Scan.status == "queued")
            .values(status="running", started_at=utcnow())
            .execution_options(synchronize_session=False)
        ).rowcount
        s.commit()
        if not claimed:
            return None
        scan = s.get(Scan, key)
        if scan is None:
            return None
        try:
            target = json.loads(scan.target_json)
        except (TypeError, ValueError):
            target = {}
        return target if isinstance(target, dict) else {}


def _finish(
    sf, key: str, status: str, *, phase: str, message: str, level: str, error: str | None = None
) -> None:
    """End the scan without results: findings deleted (R42), status, one closing event."""
    with sf() as s:
        scan = s.get(Scan, key)
        if scan is None:
            return
        s.execute(delete(Finding).where(Finding.scan_id == key))
        scan.status = status
        scan.error_text = error
        scan.finished_at = utcnow()
        s.add(ScanEvent(scan_id=key, phase=phase, level=level, message=message))
        s.commit()


def _merge_diagnostics(scan: Scan, value: dict[str, Any]) -> None:
    try:
        stored = json.loads(scan.diagnostics_json)
    except (TypeError, ValueError):
        stored = {}
    if not isinstance(stored, dict):
        stored = {}
    scan.diagnostics_json = json.dumps({**stored, "network": value}, default=str)


def _store_target(sf, key: str, target: dict[str, Any]) -> None:
    with sf() as s:
        scan = s.get(Scan, key)
        if scan is not None:
            scan.target_json = json.dumps(target)
            s.commit()


def _store_diagnostics(sf, key: str, value: dict[str, Any]) -> None:
    with sf() as s:
        scan = s.get(Scan, key)
        if scan is not None:
            _merge_diagnostics(scan, value)
            s.commit()


# ---- small helpers ------------------------------------------------------------------------------


def _where(plan: NetScanPlan) -> str:
    return "this computer" if plan.mode == "this_machine" else plan.label


def _plural(n: int, one: str, many: str | None = None) -> str:
    return f"{n} {one if n == 1 else (many or one + 's')}"


def _reason_suffix(result: PhaseResult) -> str:
    if result.status == "ran":
        return ""
    words = _REASON_WORDS.get(result.reason or "", result.reason or result.status)
    return f" ({result.status}: {words})"


def _sum_totals(parts: list[EgressTotals]) -> EgressTotals:
    out = EgressTotals()
    for part in parts:
        for f in fields(EgressTotals):
            setattr(out, f.name, getattr(out, f.name) + getattr(part, f.name))
    return out


def _parse_z(text: object) -> datetime | None:
    if not isinstance(text, str):
        return None
    try:
        return datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
    except ValueError:
        return None


def _needs_resolve(target: dict[str, Any]) -> bool:
    """A typed host name whose pinned resolution is older than PIN_MAX_AGE_S (spec §5.3)."""
    host = target.get("host")
    if target.get("mode") != "host" or not isinstance(host, str) or not host:
        return False
    decision = netpolicy.check_target("network", host)
    if decision.reason_code != "name_ok":
        return False  # an IP literal or localhost: nothing to look up
    resolved = _parse_z(target.get("resolved_at"))
    if resolved is None:
        return True
    return (datetime.now(UTC) - resolved).total_seconds() > PIN_MAX_AGE_S


class _Progress:
    """Phase progress from the probes, written off the loop at most every PROGRESS_TICK_S."""

    def __init__(self, band: ProgressBand) -> None:
        self._band = band
        self._fraction: float | None = None
        self._task: asyncio.Task[None] | None = None

    def __call__(self, fraction: float) -> None:
        self._fraction = fraction

    async def _flush(self) -> None:
        fraction, self._fraction = self._fraction, None
        if fraction is not None:
            await asyncio.to_thread(self._band.at, fraction)

    async def _tick(self) -> None:
        while True:
            await asyncio.sleep(PROGRESS_TICK_S)
            await self._flush()

    async def __aenter__(self) -> "_Progress":
        self._task = asyncio.create_task(self._tick())
        return self

    async def __aexit__(self, *exc: object) -> None:
        if self._task is not None:
            self._task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._task
        self._fraction = None  # the next phase's start event moves progress on


# ---- phase-end lines ----------------------------------------------------------------------------


def _end_text(name: str, result: PhaseResult, obs: ScanObs, t: NetTransport) -> str:
    ports = [p for target in obs.targets.values() for p in target.ports.values()]
    if name == "net_ports":
        states = [p.state for p in ports]
        text = (
            f"Ports: {states.count('open')} open, {states.count('closed')} closed, "
            f"{states.count('filtered')} filtered"
        )
    elif name == "net_services":
        named = sum(1 for p in ports if p.state == "open" and (p.product or p.banner))
        text = f"Services: {_plural(named, 'service')} identified"
    elif name == "net_http":
        web = [p for p in ports if p.http is not None and p.http.status is not None]
        paths = sum(len(p.http.paths) for p in web if p.http is not None)
        text = f"Web: {_plural(len(web), 'service')}, {_plural(paths, 'path')} checked"
    elif name == "net_tls":
        tls = [p for p in ports if p.tls is not None and p.tls.negotiated]
        worst = summary.worst_grade(tls)
        text = f"TLS: {_plural(len(tls), 'port')} assessed" + (
            f", worst grade {worst}" if worst else ""
        )
    else:
        text = ratelimit.end_text(obs.rate_limit) or "Login rate limit: not checked"
    connections = t.ledger.totals.connections
    return (
        f"{text}{_reason_suffix(result)} · {_plural(connections, 'connection')}"
        f" · limit {t.caps.max_connections}"
    )


# ---- the steps ----------------------------------------------------------------------------------


async def _fail(run: _Run, message: str, hint: str = "", **diagnostics: Any) -> None:
    if diagnostics:
        run.diagnostics.update(diagnostics)
        await asyncio.to_thread(_store_diagnostics, run.sf, run.key, run.diagnostics)
    text = f"{message}. {hint}" if hint else message
    await asyncio.to_thread(
        _finish, run.sf, run.key, "failed", phase=run.phase, message=text, level="error",
        error=message,
    )  # fmt: skip
    raise _Ended


async def _check_switch(run: _Run) -> None:
    app_settings = await asyncio.to_thread(read_settings, run.sf)
    run.app_settings = app_settings
    switch = netpolicy.network_switch(run.ctx.settings, app_settings)
    if switch.allowed:
        return
    if switch.reason_code == "hard_off":
        await _fail(run, HARD_OFF_TEXT, HARD_OFF_HINT)
    await _fail(run, OFF_TEXT, OFF_HINT)


async def _still_switched_on(run: _Run) -> None:
    """Re-read the switch once a session is registered (spec §3.5).

    `kill_all` reaches only registered sessions, so a switch turned off between sessions
    (while listeners are listed, the plan is built, or after the resolve session closed)
    is caught here, before the new session sends anything.
    """
    app_settings = await asyncio.to_thread(read_settings, run.sf)
    if not netpolicy.network_switch(run.ctx.settings, app_settings).allowed:
        raise _Stop("killed")


async def _resolve_again(run: _Run) -> None:
    """Spec §5.3 step 4: re-do a stale pin once; a changed scope fails the scan."""
    target = run.target
    host, old_ip, old_scope = target["host"], target.get("ip"), target.get("scope")
    run.phase = "net_resolve"
    lo, hi = _BANDS["net_resolve"]
    await asyncio.to_thread(
        run.events.log, "net_resolve", f"Checking the address of {host}", pct=lo
    )
    started = time.monotonic()
    addresses: list[str] = []
    try:
        async with transport.open_transport(
            run.key,
            scope=old_scope or "private",
            ports=[],
            cancel=run.ctx.cancel,
            sink=run.events.egress,
            phase="net_resolve",
        ) as net:
            run.totals.append(net.ledger.totals)
            await _still_switched_on(run)
            try:
                addresses = await net.resolve(host)
            except EgressDenied as exc:
                if exc.code in _ENDING_CODES:
                    raise _Stop(exc.code) from None
                raise
            reason = net.session.reason
    except transport.TargetUnresolved:
        run.timings["net_resolve"] = round(time.monotonic() - started, 3)
        await _fail(run, UNRESOLVED_TEXT.format(host=host), UNRESOLVED_HINT)
    run.timings["net_resolve"] = round(time.monotonic() - started, 3)
    if reason in _ENDING_CODES:
        raise _Stop(reason)
    new_ip = gate.pin(addresses)
    try:
        new_scope: str | None = gate.classify_addresses(addresses)
    except ApiError:
        new_scope = None  # an address the gate now refuses: the target is not the same one
    if new_scope == "public" and not gate.allowlisted(run.app_settings, host, new_ip):
        new_scope = None  # a public server must still be on the allowed list (spec §5.5)
    if new_scope != old_scope:
        await _fail(
            run,
            TARGET_CHANGED_TEXT.format(host=host, old=old_ip, new=new_ip),
            error=TARGET_CHANGED_CODE,
            addresses=addresses,
        )
    if new_ip != old_ip:
        await asyncio.to_thread(
            run.events.log, "net_resolve", MOVED_TEXT.format(host=host, old=old_ip, new=new_ip)
        )
    target.update(ip=new_ip, ips=list(addresses), resolved_at=_now_z())
    await asyncio.to_thread(_store_target, run.sf, run.key, target)
    await asyncio.to_thread(run.events.log, "net_resolve", f"Address: {host} → {new_ip}", pct=hi)


def _now_z() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


async def _listeners(run: _Run) -> LocalView:
    run.phase = "net_listeners"
    lo, hi = _BANDS["net_listeners"]
    await asyncio.to_thread(
        run.events.log, "net_listeners", "Listing what listens on this computer", pct=lo
    )
    started = time.monotonic()
    view = await asyncio.to_thread(local_view, run.ctx.settings)
    run.timings["net_listeners"] = round(time.monotonic() - started, 3)
    source = f" (from {view.listeners_source})" if view.listeners_source else ""
    await asyncio.to_thread(
        run.events.log,
        "net_listeners",
        f"Listeners: {_plural(len(view.listeners), 'service')} found{source}",
        pct=hi,
    )
    return view


def _attach_listeners(obs: ScanObs, view: LocalView, plan: NetScanPlan) -> None:
    """Each listener goes to the target that dials its port (the first target otherwise)."""
    if not obs.targets:
        return
    first = next(iter(obs.targets.values()))
    by_port = {(p.spec.port, p.bind): p.ip for p in plan.ports}
    for lis in view.listeners:
        ip = by_port.get((lis.port, lis.bind))
        obs.targets.get(ip, first).listeners.append(lis)


def _phases(plan: NetScanPlan) -> list[tuple[str, Phase, bool]]:
    probes = plan.probes
    return [
        ("net_ports", run_ports, True),
        ("net_services", run_services, probes.banners),
        ("net_http", run_http, probes.http),
        ("net_tls", run_tls, probes.tls),
        ("net_ratelimit", run_ratelimit, probes.rate_limit),
    ]


async def _run_phases(
    run: _Run, plan: NetScanPlan, obs: ScanObs, results: dict[str, PhaseResult]
) -> None:
    """The probing phases in one egress session; raises `_Stop` on cancel or kill."""
    stop: str | None = None
    async with transport.open_transport(
        run.key,
        scope=plan.scope,
        ports=[(p.ip, p.real_port) for p in plan.ports],
        cancel=run.ctx.cancel,
        sink=run.events.egress,
        caps=plan.caps,
        phase="net_ports",
    ) as t:
        run.totals.append(t.ledger.totals)
        await _still_switched_on(run)
        try:
            for name, fn, enabled in _phases(plan):
                if not enabled:
                    results[name] = PhaseResult("skipped", "probe_off")
                    continue
                ports = results.get("net_ports")
                if ports is not None and ports.reason == summary.UNREACHABLE:
                    results[name] = PhaseResult("skipped", summary.UNREACHABLE)
                    continue
                if stop is None:
                    try:
                        t.check()
                    except EgressDenied as exc:
                        stop = _stopped(exc)
                        await _warn_stop(run, name, stop)
                if stop is not None:
                    results[name] = PhaseResult("partial", stop)
                    continue
                result = await _one_phase(run, t, plan, obs, name, fn)
                results[name] = result
                if result.status == "partial" and result.reason in _STOP_TEXTS:
                    await _warn_stop(run, name, result.reason)
                    if _ends_the_scan(t, result.reason):
                        stop = result.reason
        except EgressDenied as exc:
            if exc.code in _ENDING_CODES:
                raise _Stop(exc.code) from None
            raise
        reason = t.session.reason
    if reason in _ENDING_CODES:
        raise _Stop(reason)


def _ends_the_scan(t: NetTransport, reason: str) -> bool:
    """A cap stops opening connections for its own phase only (spec §3.3): the HTTP or TLS
    budget running short leaves the later phases their own. The wall clock, or no connection
    left at all, skips everything after it."""
    return reason != "cap_reached" or t.remaining("connections") <= 0


def _stopped(exc: EgressDenied) -> str:
    reason = _STOP_REASONS.get(exc.code)
    if reason is None:
        raise exc
    return reason


async def _warn_stop(run: _Run, phase: str, stop: str) -> None:
    await asyncio.to_thread(run.events.log, phase, _STOP_TEXTS[stop], level="warn")


async def _one_phase(
    run: _Run, t: NetTransport, plan: NetScanPlan, obs: ScanObs, name: str, fn: Phase
) -> PhaseResult:
    lo, hi = _BANDS[name]
    run.phase = name
    t.ledger.phase = name
    await asyncio.to_thread(
        run.events.log, name, _START_TEXTS[name].format(where=_where(plan)), pct=lo
    )
    started = time.monotonic()
    async with _Progress(run.events.band(lo, hi)) as progress:
        try:
            result = await fn(t, plan, obs, progress=progress)
        except EgressDenied as exc:
            result = PhaseResult("partial", _stopped(exc))
    # The wall clock or a cap may have closed the sockets without the phase noticing.
    cut = _STOP_REASONS.get(t.session.reason or "")
    if cut is not None and result.status == "ran":
        result = PhaseResult("partial", cut, result.done, result.total)
    run.timings[name] = round(time.monotonic() - started, 3)
    await asyncio.to_thread(run.events.log, name, _end_text(name, result, obs, t))
    return result


def _probed(obs: ScanObs) -> dict[str, set[int]]:
    """Phase -> plan ports it probed again; a port found closed proves every rule on it gone."""
    probed: dict[str, set[int]] = {phase: set() for phase in RESOLVING_PHASES}
    for target in obs.targets.values():
        for port in target.ports.values():
            phases = set(port.probed)
            if "net_ports" in phases and port.state == "closed":
                phases.update(RESOLVING_PHASES)
            for phase in phases:
                probed.setdefault(phase, set()).add(port.port)
    return probed


def _commit_summary(
    run: _Run,
    plan: NetScanPlan,
    obs: ScanObs,
    coverage: dict[str, str],
    reasons: dict[str, str],
    totals: EgressTotals,
    tls: dict[str, bool],
) -> dict[str, Any] | None:
    """One session: carry-forward, summary, network_json, diagnostics; None if the row is gone."""
    sf, key = run.sf, run.key
    with sf() as s:
        scan = s.get(Scan, key)
        if scan is None:
            return None
        carried = carry.apply(s, key, utcnow(), coverage, _probed(obs))
        s.flush()
        rows = list(s.scalars(select(Finding).where(Finding.scan_id == key)))
        doc = compute_summary(rows, coverage)
        # R102: a grade is given when at least one target answered; partial coverage only
        # changes the confidence copy.
        evaluated = reasons.get("exposure") != summary.UNREACHABLE
        doc["incomplete"] = not evaluated
        doc["grade"] = grade_for(doc["risk"]) if evaluated else None
        doc["coverage_reasons"] = reasons
        doc["carry"] = carried
        doc["network"] = summary.network_counts(obs)
        doc["by_status"] = count_by_status(s, [key])[key]
        scan.summary_json = json.dumps(doc)
        scan.network_json = json.dumps(
            summary.network_document(plan, obs, totals, run.timings, tls)
        )
        run.diagnostics.update(egress=totals.as_dict(), timings=dict(run.timings), local_tls=tls)
        _merge_diagnostics(scan, run.diagnostics)
        s.commit()
        return doc


async def _results(run: _Run, plan: NetScanPlan, obs: ScanObs, results: dict) -> None:
    """Map, persist, carry forward, summarise and finish the scan `done`."""
    ctx = run.ctx
    run.phase = "summary"
    lo, _hi = _BANDS["summary"]
    await asyncio.to_thread(run.events.log, "summary", "Writing the results", pct=lo)
    started = time.monotonic()
    mctx = MapContext(
        target_key=plan.target_key,
        host=plan.host,
        scope=plan.scope,
        this_machine=plan.mode == "this_machine",
    )
    drafts = [d for target in obs.targets.values() for d in map_target(target, mctx)]
    drafts += map_rate_limit(obs.rate_limit, mctx)

    def check() -> None:
        if ctx.cancel.is_set():
            raise ScanCancelled()

    persisted = await asyncio.to_thread(
        persist_subject_drafts, run.sf, run.key, drafts, check=check
    )
    await asyncio.to_thread(run.events.findings, persisted.inserted)
    coverage, reasons = summary.network_coverage(results, obs, plan.probes)
    check()
    run.timings["summary"] = round(time.monotonic() - started, 3)
    totals = _sum_totals(run.totals)
    tls = {"legacy_versions": local_tls().legacy_versions, "weak_ciphers": local_tls().weak_ciphers}
    doc = await asyncio.to_thread(_commit_summary, run, plan, obs, coverage, reasons, totals, tls)
    if doc is None:
        log.info("network scan %s was deleted while running; stopping", run.key)
        return
    # The summary is committed: from here on the scan is done whatever happens (R11 analogue).
    by_status = doc.get("by_status") or {}
    issues = sum(int(by_status.get(status, 0)) for status in OPEN_STATUSES)
    if doc["carry"]["carried"]:
        await asyncio.to_thread(
            run.events.log,
            "summary",
            f"Carried triage for {_plural(doc['carry']['carried'], 'finding')} "
            "from the previous check",
        )
    await asyncio.to_thread(
        run.events.done,
        f"Network check finished: {_plural(issues, 'issue')} on {plan.label}",
    )


async def _stopped_ending(run: _Run, code: str) -> None:
    cancel = run.ctx.cancel
    if cancel.is_set() and cancel.reason == SHUTDOWN:
        await asyncio.to_thread(
            _finish, run.sf, run.key, "failed", phase=run.phase, message=NET_INTERRUPTED_TEXT,
            level="error", error=NET_INTERRUPTED_TEXT,
        )  # fmt: skip
        return
    text = KILLED_TEXT if code == "killed" and not cancel.is_set() else STOPPED_TEXT
    await asyncio.to_thread(
        _finish, run.sf, run.key, "cancelled", phase=run.phase, message=text, level="warn"
    )


async def run_network_scan(key: str, ctx: JobContext) -> None:
    """The `network_scan` job: key = the scan id (R62)."""
    sf = ctx.session_factory
    target = await asyncio.to_thread(_claim, sf, key)
    if target is None:
        return  # gone, or cancelled while it waited (R86)
    run = _Run(key, ctx, ScanEvents(sf, key), target)
    try:
        await _check_switch(run)
        if _needs_resolve(run.target):
            await _resolve_again(run)
        view: LocalView | None = None
        if run.target.get("mode") == "this_machine":
            view = await _listeners(run)
        plan = build_plan(key, run.target, ctx.settings, view=view)
        obs = new_obs(plan)
        if view is not None:
            _attach_listeners(obs, view, plan)
        obs.local_tls = {
            "legacy_versions": local_tls().legacy_versions,
            "weak_ciphers": local_tls().weak_ciphers,
        }
        results: dict[str, PhaseResult] = {}
        await _run_phases(run, plan, obs, results)
        if ctx.cancel.is_set():
            raise _Stop("cancelled")
        await _results(run, plan, obs, results)
    except _Ended:
        return
    except (_Stop, ScanCancelled) as exc:
        await _stopped_ending(run, exc.code if isinstance(exc, _Stop) else "cancelled")
