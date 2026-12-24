"""The login rate-limit phase (`net_ratelimit`, opt-in): up to 20 `GET`s of one page (spec §6.6).

Candidate: after the HTTP phase, the first service (https before http, then plan order) whose
recorded `GET` of a `LOGIN_PATHS` entry answered 200, 401 or 405 (that path, in `LOGIN_PATHS`
order), or whose root page had a password field (then `/`). One candidate per scan.

Probe: sequential `GET`s of that path, each on a fresh connection through `http_request`, each
starting no earlier than `spacing_s` after the previous one started. It stops at the first
`429` or `503` with `Retry-After` (`limited`, `first_429_at` = that probe request's number; the
HTTP phase's earlier load of the page is not counted), any other `5xx` (`stopped` /
`server_errors`), a connection error (`stopped` / `connection_error`), or a response slower
than both `SLOW_FLOOR_S` and `SLOW_FACTOR` × the median of the first three: one
`SLOW_PAUSE_S` pause and one retry, still slow (or no request left for the retry) →
`stopped` / `slow`. Every request counts toward `requests`, retries included, so no probe
sends more. After `requests` answers with no limit: any `LIMIT_HEADERS` seen →
`headers_only`, else `not_observed`. Header *names* only are kept. Cancel and kill propagate;
the HTTP cap or the wall clock end the probe as `stopped` with `cap_reached` / `time_limit`.
"""

from __future__ import annotations

import asyncio
import statistics
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass

from app.netpolicy import EgressDenied
from app.network import consoles
from app.network.http_probe import HttpError, HttpResponse, Scheme, http_request
from app.network.observations import (
    HttpObs,
    NetScanPlan,
    PhaseResult,
    PortObs,
    Progress,
    RateLimitObs,
    ScanObs,
)
from app.network.transport import NetTransport

PHASE = "net_ratelimit"
SLOW_FLOOR_S = 1.0
SLOW_FACTOR = 3.0
SLOW_PAUSE_S = 2.0
LIMIT_HEADERS = (
    "ratelimit-limit",
    "ratelimit-remaining",
    "ratelimit-reset",
    "x-ratelimit-limit",
    "x-ratelimit-remaining",
    "x-ratelimit-reset",
    "retry-after",
)
LOGIN_STATUSES = frozenset({200, 401, 405})
BASELINE = 3  # the first answers whose median is the "normal" response time

_STOP_REASONS = {"cap_reached": "cap_reached", "wall_exceeded": "time_limit"}

Sleep = Callable[[float], Awaitable[object]]
Clock = Callable[[], float]


def _noop(_fraction: float) -> None:
    return None


@dataclass(frozen=True)
class Candidate:
    ip: str
    port: int  # the port dialled
    scheme: str
    path: str
    host: str | None
    host_port: int | None = None  # the plan port (Host header, evidence) when it differs


# ---- candidate ----------------------------------------------------------------------------


def _login_path(http: HttpObs) -> str | None:
    answered = {
        hp.path: hp.status for hp in http.paths if hp.method == "GET" and hp.status is not None
    }
    for path in consoles.LOGIN_PATHS:
        if answered.get(path) in LOGIN_STATUSES:
            return path
    return "/" if http.password_form else None


def _answered(plan: NetScanPlan, obs: ScanObs) -> list[tuple[str, int, PortObs, HttpObs]]:
    """(ip, real port, port, its root page) of every port whose root answered, in plan order."""
    out: list[tuple[str, int, PortObs, HttpObs]] = []
    for planned in plan.ports:
        target = obs.targets.get(planned.ip)
        port = target.ports.get(planned.spec.port) if target is not None else None
        http = port.http if port is not None else None
        if port is not None and http is not None and http.status is not None:
            out.append((planned.ip, planned.real_port, port, http))
    return out


def pick_candidate(plan: NetScanPlan, obs: ScanObs) -> Candidate | None:
    """The one page to probe, or None when no answering service has a login page."""
    services = sorted(_answered(plan, obs), key=lambda s: s[3].scheme != "https")  # stable
    for ip, real_port, port, http in services:
        path = _login_path(http)
        if path is not None:
            return Candidate(ip, real_port, http.scheme, path, plan.host, host_port=port.port)
    return None


# ---- probe --------------------------------------------------------------------------------


def _limited(resp: HttpResponse) -> bool:
    return resp.status == 429 or (resp.status == 503 and resp.header("retry-after") is not None)


def _limit_headers(resp: HttpResponse) -> list[str]:
    names = {name for name, _value in resp.headers}
    return [name for name in LIMIT_HEADERS if name in names]


def _slow(seconds: float, baseline: list[float]) -> bool:
    if len(baseline) < BASELINE:
        return False
    return seconds > SLOW_FLOOR_S and seconds > SLOW_FACTOR * statistics.median(baseline)


async def probe(
    t: NetTransport,
    cand: Candidate,
    *,
    requests: int,
    spacing_s: float,
    sleep: Sleep = asyncio.sleep,
    clock: Clock = time.monotonic,
    progress: Progress = _noop,
) -> RateLimitObs:
    """Up to `requests` sequential `GET`s of `cand.path`, `spacing_s` apart (see the module)."""
    rl = RateLimitObs(
        ip=cand.ip,
        port=cand.host_port if cand.host_port is not None else cand.port,
        scheme=cand.scheme,
        path=cand.path,
        outcome="stopped",
        requests=0,
        statuses=[],
        first_429_at=None,
        headers=[],
        stop_reason=None,
    )
    scheme: Scheme = "https" if cand.scheme == "https" else "http"
    baseline: list[float] = []  # seconds, the first BASELINE answers
    retrying = False
    last_start: float | None = None
    while rl.requests < requests:
        if last_start is not None:
            wait = spacing_s - (clock() - last_start)
            if wait > 0:
                await sleep(wait)
        last_start = clock()
        try:
            resp = await http_request(
                t,
                cand.ip,
                cand.port,
                scheme=scheme,
                host=cand.host,
                path=cand.path,
                method="GET",
                purpose="rate_limit",
                host_port=cand.host_port,
                read_body=False,
            )
        except EgressDenied as exc:
            reason = _STOP_REASONS.get(exc.code)
            if reason is None:
                raise  # cancelled, killed, not_allowed: the scan ends
            rl.stop_reason = reason
            return rl
        except HttpError:
            t.check()  # a socket closed by cancel or kill: stop the scan, not just the probe
            rl.requests += 1
            rl.stop_reason = "connection_error"
            return rl
        rl.requests += 1
        progress(rl.requests / requests)
        rl.statuses.append(resp.status)
        for name in _limit_headers(resp):
            if name not in rl.headers:
                rl.headers.append(name)
        if _limited(resp):
            rl.outcome, rl.first_429_at = "limited", rl.requests
            return rl
        if resp.status >= 500:
            rl.stop_reason = "server_errors"
            return rl
        seconds = resp.ms / 1000
        if _slow(seconds, baseline):
            if retrying or rl.requests >= requests:  # still slow, or no request left to retry
                rl.stop_reason = "slow"
                return rl
            retrying = True
            await sleep(SLOW_PAUSE_S)
            continue
        retrying = False
        if len(baseline) < BASELINE:
            baseline.append(seconds)
    rl.outcome = "headers_only" if rl.headers else "not_observed"
    return rl


# ---- the phase ----------------------------------------------------------------------------


async def run_ratelimit(
    t: NetTransport,
    plan: NetScanPlan,
    obs: ScanObs,
    *,
    progress: Progress = _noop,
    sleep: Sleep = asyncio.sleep,
    clock: Clock = time.monotonic,
) -> PhaseResult:
    """Probe the one login page the HTTP phase found; sets `obs.rate_limit`."""
    if not plan.probes.rate_limit:
        return PhaseResult("skipped", "probe_off")
    services = _answered(plan, obs)
    if not services:
        return PhaseResult("skipped", "no_http_service")
    cand = pick_candidate(plan, obs)
    if cand is None:
        return PhaseResult("skipped", "no_login_page")
    for ip, real_port, port, _http in services:
        if (ip, real_port) == (cand.ip, cand.port):
            port.probed.add(PHASE)
    total = plan.caps.ratelimit_requests
    rl = await probe(
        t,
        cand,
        requests=total,
        spacing_s=plan.caps.ratelimit_spacing_s,
        sleep=sleep,
        clock=clock,
        progress=progress,
    )
    obs.rate_limit = rl
    progress(1.0)
    if rl.outcome == "stopped":
        reason = rl.stop_reason if rl.stop_reason in _STOP_REASONS.values() else "server_errors"
        return PhaseResult("partial", reason, rl.requests, total)
    return PhaseResult("ran", None, rl.requests, total)


def end_text(rl: RateLimitObs | None) -> str | None:
    """The phase-end event text: "Login rate limit: <outcome> after <n> requests"."""
    if rl is None:
        return None
    noun = "request" if rl.requests == 1 else "requests"
    return f"Login rate limit: {rl.outcome.replace('_', ' ')} after {rl.requests} {noun}"
