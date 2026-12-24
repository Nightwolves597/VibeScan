"""The ports phase (`net_ports`): one TCP connect per planned port, closed at once.

Outcome per port (spec §6.2): connected → `open` with the dial time; refused (or reset) →
`closed`; a timeout → `filtered`, except on loopback where it is `closed` (Windows answers a
closed loopback port only after its SYN retries, sometimes past the timeout); a network or host
unreachable error → `filtered`, and the third in a row for one target marks the target
unreachable and leaves its remaining ports `skipped`. Nothing is read or written, and no port
is connected twice.

Ports run on `caps.concurrency` worker tasks (the transport's slot is the hard bound). Until a
target has answered once, its ports go one at a time, so an unreachable target costs exactly
`UNREACHABLE_AFTER` attempts instead of a whole slot's worth. A cap or the wall clock stops
the phase (`partial`); cancel and kill propagate as `EgressDenied`.
"""

from __future__ import annotations

import asyncio
import errno
from dataclasses import dataclass, field

from app.netpolicy import EgressDenied
from app.network.observations import (
    NetScanPlan,
    PhaseResult,
    PlannedPort,
    PortObs,
    Progress,
    ScanObs,
    TargetObs,
)
from app.network.transport import NetTransport

PHASE = "net_ports"
UNREACHABLE_AFTER = 3

_UNREACHABLE_ERRNOS = frozenset({errno.ENETUNREACH, errno.EHOSTUNREACH})
# WSAENETUNREACH, WSAEHOSTUNREACH; the Proactor loop's ConnectEx reports the same failures as
# ERROR_NETWORK_UNREACHABLE and ERROR_HOST_UNREACHABLE.
_UNREACHABLE_WINERRORS = frozenset({10051, 10065, 1231, 1232})
# EgressDenied codes that end this phase early instead of the scan.
_STOP_REASONS = {"cap_reached": "cap_reached", "wall_exceeded": "time_limit"}


def _noop(_fraction: float) -> None:
    return None


def is_unreachable(exc: OSError) -> bool:
    """A network or host unreachable error (POSIX errno or Windows winerror)."""
    if exc.errno in _UNREACHABLE_ERRNOS:
        return True
    return getattr(exc, "winerror", None) in _UNREACHABLE_WINERRORS


def new_obs(plan: NetScanPlan) -> ScanObs:
    """One target per address, one `skipped` port per planned port, labelled as the plan is."""
    targets = {ip: TargetObs(ip=ip, label=plan.label, ports={}) for ip in plan.ips}
    for planned in plan.ports:
        target = targets.get(planned.ip)
        if target is None:
            target = targets[planned.ip] = TargetObs(ip=planned.ip, label=plan.label, ports={})
        spec = planned.spec
        target.ports[spec.port] = PortObs(
            port=spec.port,
            real_port=planned.real_port,
            state="skipped",
            service=spec.service,
            bind=planned.bind,
            process=planned.process,
            custom=spec.custom,
        )
    return ScanObs(targets=targets)


@dataclass
class _TargetRun:
    gate: asyncio.Lock = field(default_factory=asyncio.Lock)
    answered: bool = False  # some port gave an answer other than "unreachable"
    streak: int = 0  # unreachable errors in a row


def _unreachable(target: TargetObs) -> bool:
    """Marked unreachable, or nothing open and at least 90 % of the probed ports filtered."""
    if not target.reachable:
        return True
    states = [p.state for p in target.ports.values() if p.state != "skipped"]
    if not states or "open" in states:
        return False
    return states.count("filtered") * 10 >= len(states) * 9


async def run_ports(
    t: NetTransport, plan: NetScanPlan, obs: ScanObs, *, progress: Progress = _noop
) -> PhaseResult:
    """Connect once to every planned port and record open / closed / filtered."""
    total = len(plan.ports)
    if total == 0:
        return PhaseResult("ran", None, 0, 0)
    loopback = t.scope == "loopback"
    runs = {ip: _TargetRun() for ip in obs.targets}
    pending = iter(plan.ports)
    stop: str | None = None
    finished = 0
    probed = 0

    async def probe(planned: PlannedPort) -> bool:
        """One connect; False when the port was left `skipped`."""
        nonlocal stop
        target = obs.targets[planned.ip]
        if stop is not None or not target.reachable:
            return False
        port = target.ports[planned.spec.port]
        run = runs[planned.ip]
        try:
            async with t.connect(planned.ip, planned.real_port, purpose="connect") as stream:
                port.state = "open"
                port.connect_ms = stream.connect_ms
        except EgressDenied as exc:
            reason = _STOP_REASONS.get(exc.code)
            if reason is None:
                raise  # cancelled, killed, not_allowed: the scan ends
            stop = stop or reason
            return False
        except ConnectionError:  # refused, or reset by the peer: something answered
            port.state = "closed"
        except TimeoutError:
            port.state = "closed" if loopback else "filtered"
        except OSError as exc:
            if is_unreachable(exc):
                port.state = "filtered"
                port.probed.add(PHASE)
                run.streak += 1
                if run.streak >= UNREACHABLE_AFTER:
                    target.reachable = False
                return True
            port.state = "closed" if loopback else "filtered"
        port.probed.add(PHASE)
        run.streak = 0
        run.answered = True
        return True

    async def take(planned: PlannedPort) -> bool:
        run = runs[planned.ip]
        if not run.answered:
            async with run.gate:
                if not run.answered:
                    return await probe(planned)
        return await probe(planned)

    async def worker() -> None:
        nonlocal finished, probed
        for planned in pending:  # shared by every worker: each port is taken once
            if await take(planned):
                probed += 1
            finished += 1
            progress(finished / total)

    workers = [asyncio.create_task(worker()) for _ in range(min(t.caps.concurrency, total))]
    try:
        await asyncio.gather(*workers)
    except BaseException:
        for task in workers:
            task.cancel()
        await asyncio.gather(*workers, return_exceptions=True)
        raise

    with_ports = [target for target in obs.targets.values() if target.ports]
    if with_ports and all(_unreachable(target) for target in with_ports):
        return PhaseResult("skipped", "target_unreachable", probed, total)
    if stop is not None:
        return PhaseResult("partial", stop, probed, total)
    return PhaseResult("ran", None, probed, total)
