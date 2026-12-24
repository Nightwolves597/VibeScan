"""The scan plan of one network check: which `(ip, port)` pairs the job may dial (no I/O).

Host mode plans the 57 plan ports plus the custom ones on the pinned IP. With
`Settings.network_test_slots` set and a loopback target, only the slotted plan ports (each on
its real port) and the custom ports are planned, so tests never touch real local services
(plan decision 5). This computer plans its listeners by bind (plan decision 6).
"""

import ipaddress
from collections.abc import Mapping
from typing import Any

from app.config import Settings
from app.netpolicy import NETWORK_CAPS, Scope
from app.network.local import LocalView, local_view
from app.network.observations import NetScanPlan, PlannedPort, Probes
from app.network.ports import NEVER_SEND_PORTS, PortSpec, plan_ports

PIN_MAX_AGE_S = 900  # a pinned resolution older than this is re-done when the job starts
MAX_LISTENERS = 60
LOOPBACK_IP = "127.0.0.1"


def parse_slots(raw: str | None) -> dict[int, int]:
    """`"6379=50001,443=50002"` -> `{6379: 50001, 443: 50002}`; None or empty -> `{}`.

    The format is validated by `Settings`; this only splits it.
    """
    if not raw:
        return {}
    slots: dict[int, int] = {}
    for pair in raw.split(","):
        port, real = pair.split("=", 1)
        slots[int(port)] = int(real)
    return slots


def _is_ip(text: str) -> bool:
    try:
        ipaddress.ip_address(text)
    except ValueError:
        return False
    return True


def _probes(target: Mapping[str, Any]) -> Probes:
    raw = target.get("probes") or {}
    return Probes(**{k: bool(raw[k]) for k in ("banners", "http", "tls", "rate_limit") if k in raw})


def _listener_spec(port: int) -> PortSpec:
    """A listener port outside the plan: nothing known about it until it answers."""
    return PortSpec(
        port, "unknown", "listener", False, False, None, port in NEVER_SEND_PORTS, False
    )


def _host_ports(
    scan_id: str, target: Mapping[str, Any], settings: Settings, scope: Scope
) -> list[PlannedPort]:
    ip = target["ip"]
    specs = plan_ports(list(target.get("custom_ports") or []), seed=scan_id)
    slots = parse_slots(settings.network_test_slots) if scope == "loopback" else {}
    if not slots:
        return [PlannedPort(spec, ip, spec.port) for spec in specs]
    return [
        PlannedPort(spec, ip, slots.get(spec.port, spec.port))
        for spec in specs
        if spec.custom or spec.port in slots
    ]


def _local_ports(scan_id: str, target: Mapping[str, Any], view: LocalView) -> list[PlannedPort]:
    custom = list(target.get("custom_ports") or [])
    specs = plan_ports(custom, seed=scan_id)
    if view.listeners_source is None:
        return [PlannedPort(spec, LOOPBACK_IP, spec.port) for spec in specs]
    exposed_ip = view.lan[0].ip if view.lan else LOOPBACK_IP
    by_port = {listener.port: listener for listener in view.listeners}
    plan_specs = [spec for spec in specs if not spec.custom and spec.port in by_port]
    planned = {spec.port for spec in plan_specs}
    custom_specs = {spec.port: spec for spec in specs if spec.custom}
    rest = [
        custom_specs.get(port) or _listener_spec(port)
        for port in sorted(by_port)
        if port not in planned
    ]
    ports = []
    for spec in (plan_specs + rest)[:MAX_LISTENERS]:
        listener = by_port[spec.port]
        ip = LOOPBACK_IP if listener.bind == "loopback" else exposed_ip
        ports.append(PlannedPort(spec, ip, spec.port, listener.bind, listener.process))
    listed = set(by_port)
    ports += [
        PlannedPort(spec, LOOPBACK_IP, spec.port)
        for spec in specs
        if spec.custom and spec.port not in listed
    ]
    return ports


def build_plan(
    scan_id: str,
    target: Mapping[str, Any],
    settings: Settings,
    *,
    view: LocalView | None = None,
) -> NetScanPlan:
    """The `NetScanPlan` of a stored `target_json`; caps are read from NETWORK_CAPS now."""
    scope: Scope = target["scope"]
    if target["mode"] == "this_machine":
        local = view or local_view(settings)
        ports = _local_ports(scan_id, target, local)
        ips = tuple(dict.fromkeys([LOOPBACK_IP, *(p.ip for p in ports)]))
        host = None
        source = local.listeners_source
    else:
        ports = _host_ports(scan_id, target, settings, scope)
        ips = (target["ip"],)
        typed = target.get("host")
        host = typed if isinstance(typed, str) and typed and not _is_ip(typed) else None
        source = None
    return NetScanPlan(
        scan_id=scan_id,
        mode=target["mode"],
        target_key=target["target_key"],
        label=target["label"],
        host=host,
        scope=scope,
        ips=ips,
        ports=tuple(ports),
        probes=_probes(target),
        caps=NETWORK_CAPS[scope],
        listeners_source=source,
    )
