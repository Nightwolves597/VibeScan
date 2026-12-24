"""Builders for the network module's tests: plans on 127.0.0.1, a transport per plan, a sink,
and stored network scans with a job context for the job's tests.

Plus `no_blocked_network` (M5-X04): import it into a test module and it is autouse there. It
fails the test when the shared no-real-network guard refused anything, even inside a worker that
swallowed the raise.
"""

import logging
import socket
import sqlite3
import time
from collections.abc import Iterator, Mapping, Sequence
from contextlib import AbstractAsyncContextManager, closing
from dataclasses import asdict
from datetime import UTC, datetime
from pathlib import Path

import pytest

from app.config import Settings
from app.db.models import Scan
from app.jobs.cancel import CancelToken
from app.jobs.events import EgressRow
from app.jobs.hooks import JobContext
from app.netpolicy import NETWORK_CAPS, NetworkCaps, Scope
from app.network.observations import NetScanPlan, PlannedPort, Probes
from app.network.ports import PORT_PLAN, plan_ports
from app.network.transport import NetTransport, open_transport
from tests import netguard
from tests.netguard import RealNetworkBlocked
from tests.seed import seed_scan

LOOPBACK = "127.0.0.1"
DEFAULT_PROBES = Probes()


def make_plan(
    slots: Mapping[int, int],
    *,
    scope: Scope = "loopback",
    host: str | None = None,
    probes: Probes = DEFAULT_PROBES,
    custom: Mapping[int, int] | None = None,
    caps: NetworkCaps | None = None,
    scan_id: str = "t1",
) -> NetScanPlan:
    """A host-mode plan whose plan ports (slot keys) and custom ports dial 127.0.0.1.

    `slots` and `custom` map a plan or custom port to the real loopback port standing in for it.
    """
    specs = {spec.port: spec for spec in PORT_PLAN}
    unknown = [port for port in slots if port not in specs]
    if unknown:
        raise ValueError(f"not plan ports: {unknown}")
    ports = [PlannedPort(specs[port], LOOPBACK, real) for port, real in slots.items()]
    custom = dict(custom or {})
    custom_specs = {s.port: s for s in plan_ports(list(custom), seed=scan_id) if s.custom}
    ports += [PlannedPort(custom_specs[port], LOOPBACK, real) for port, real in custom.items()]
    key = host or LOOPBACK
    return NetScanPlan(
        scan_id=scan_id,
        mode="host",
        target_key=key,
        label=key,
        host=host,
        scope=scope,
        ips=(LOOPBACK,),
        ports=tuple(ports),
        probes=probes,
        caps=caps or NETWORK_CAPS[scope],
    )


def transport_for(
    plan: NetScanPlan, *, cancel: CancelToken | None = None, sink=None
) -> AbstractAsyncContextManager[NetTransport]:
    """`open_transport` allowing exactly the plan's `(ip, real_port)` pairs."""
    return open_transport(
        plan.scan_id,
        scope=plan.scope,
        ports=[(p.ip, p.real_port) for p in plan.ports],
        cancel=cancel or CancelToken(),
        sink=sink,
        caps=plan.caps,
    )


class RecordingSink:
    """An egress sink that keeps every batch it is handed."""

    def __init__(self) -> None:
        self.batches: list[list[EgressRow]] = []

    def __call__(self, rows: Sequence[EgressRow]) -> int:
        self.batches.append(list(rows))
        return len(rows)


# -- job helpers (M5-B12) ------------------------------------------------------------------------

FINISHED = ("done", "failed", "cancelled")


def loopback_target(
    slots: Mapping[int, int], *, host: str = LOOPBACK, probes: dict | None = None
) -> dict:
    """A host-mode `target_json` pinned to 127.0.0.1 (scope `loopback`).

    With `Settings.network_test_slots` set to the same slots, the plan holds only the slotted
    plan ports; a slot key outside the 57-port plan becomes a custom port.
    """
    plan = {spec.port for spec in PORT_PLAN}
    return {
        "mode": "host",
        "label": host,
        "host": host,
        "target_key": host,
        "ip": LOOPBACK,
        "ips": [LOOPBACK],
        "scope": "loopback",
        "resolved_at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "probes": {**asdict(DEFAULT_PROBES), **(probes or {})},
        "custom_ports": sorted(port for port in slots if port not in plan),
    }


def seed_network_scan(sf, target: dict, *, status: str = "queued") -> str:
    return seed_scan(sf, None, status=status, grade=None, kind="network", target=target)


def job_context(sf, settings: Settings, key: str, *, cancel: CancelToken | None = None):
    return JobContext("network_scan", key, sf, settings, cancel or CancelToken())


def wait_done(sf, key: str, *, timeout: float = 30.0, poll_s: float = 0.05) -> Scan:
    """Poll until the scan is done, failed or cancelled; TimeoutError when it never is."""
    deadline = time.monotonic() + timeout
    while True:
        with sf() as s:
            scan = s.get(Scan, key)
            if scan is not None and scan.status in FINISHED:
                s.expunge(scan)
                return scan
        if time.monotonic() >= deadline:
            raise TimeoutError(f"scan {key} did not finish in {timeout} s")
        time.sleep(poll_s)


# -- the guard's refusals, even when a worker swallowed them (M5-X04) -----------------------------

BLOCKED = RealNetworkBlocked.__name__


class _BlockedLog(logging.Handler):
    """Keeps every log record (message or traceback) that names `RealNetworkBlocked`."""

    def __init__(self, sink: list[str]) -> None:
        super().__init__(logging.NOTSET)
        self.sink = sink

    def emit(self, record: logging.LogRecord) -> None:
        text = record.getMessage()
        if record.exc_info:
            text += "\n" + logging.Formatter().formatException(record.exc_info)
        if BLOCKED in text:
            self.sink.append(f"log {record.name}: {record.getMessage()} [{BLOCKED}]")


def blocked_network_scans(db_path: Path) -> list[str]:
    """Network scans whose `error_text` or events name `RealNetworkBlocked` in this database."""
    if not db_path.exists():
        return []
    like = f"%{BLOCKED}%"
    with closing(sqlite3.connect(db_path)) as db:
        failed = db.execute(
            "SELECT id FROM scans WHERE kind = 'network' AND error_text LIKE ?", (like,)
        ).fetchall()
        logged = db.execute(
            "SELECT DISTINCT e.scan_id FROM scan_events e JOIN scans s ON s.id = e.scan_id"
            " WHERE s.kind = 'network' AND e.message LIKE ?",
            (like,),
        ).fetchall()
    return [f"scan {sid}: error_text" for (sid,) in failed] + [
        f"scan {sid}: event" for (sid,) in logged
    ]


@pytest.fixture(autouse=True)
def no_blocked_network(tmp_data_dir: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[list[str]]:
    """Fail the test when the no-real-network guard refused a connection or a lookup.

    Three witnesses, checked after the app and its worker have stopped: every refusal the guard
    raised (recorded before anything can swallow it), every log record naming
    `RealNetworkBlocked` (the runner logs a crashed job, then marks its scan failed), and every
    network scan whose `error_text` or events name it. A test that trips the guard is a defect
    (`tests/netguard.py`), never a pass.
    """
    seen: list[str] = []
    real_blocked = netguard._blocked

    def record(name: str, host: object) -> RealNetworkBlocked:
        seen.append(f"guard: {name} to {host!r}")
        return real_blocked(name, host)

    monkeypatch.setattr(netguard, "_blocked", record)
    guarded_lookup = socket.getaddrinfo  # the guard's own wrapper (conftest installs it first)

    def lookup(host, *args, **kwargs):
        try:
            return guarded_lookup(host, *args, **kwargs)
        except RealNetworkBlocked:
            seen.append(f"guard: getaddrinfo {host!r}")
            raise

    monkeypatch.setattr(socket, "getaddrinfo", lookup)
    handler = _BlockedLog(seen)
    root = logging.getLogger()
    root.addHandler(handler)
    try:
        yield seen
    finally:
        root.removeHandler(handler)
    seen += blocked_network_scans(tmp_data_dir / "vibescan.db")
    if seen:
        pytest.fail(
            "the no-real-network guard refused a connection (a defect, tests/netguard.py):\n"
            + "\n".join(seen),
            pytrace=False,
        )
