"""Plan and observation types shared by the network phases (no I/O)."""

from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, Literal

from app.netpolicy import NetworkCaps, Scope
from app.network.ports import PortSpec

Bind = Literal["exposed", "loopback"]
Progress = Callable[[float], None]


@dataclass(frozen=True)
class Probes:
    banners: bool = True
    http: bool = True
    tls: bool = True
    rate_limit: bool = False


@dataclass(frozen=True)
class PlannedPort:
    spec: PortSpec
    ip: str
    real_port: int
    bind: Bind | None = None
    process: str | None = None


@dataclass(frozen=True)
class NetScanPlan:
    scan_id: str
    mode: Literal["this_machine", "host"]
    target_key: str
    label: str
    host: str | None  # the typed hostname for SNI and Host; None for IP literals and this computer
    scope: Scope
    ips: tuple[str, ...]
    ports: tuple[PlannedPort, ...]
    probes: Probes
    caps: NetworkCaps
    listeners_source: str | None = None


@dataclass
class HttpPath:
    path: str
    method: str
    status: int | None
    cls: str  # exposed | absent | protected | redirect | error
    length_bucket: str
    title: str | None = None
    signature: str | None = None
    extra: dict[str, Any] = field(default_factory=dict)


@dataclass
class HttpObs:
    scheme: str
    status: int | None
    server: str | None
    x_powered_by: str | None
    hsts: bool
    title: str | None
    password_form: bool
    landing: str | None
    location: str | None
    paths: list[HttpPath]
    error: str | None


@dataclass
class CertFacts:
    subject: str
    issuer: str
    sans: list[str]
    serial: str
    not_before: str
    not_after: str
    days_left: int
    key: str
    key_bits: int | None
    sig_hash: str | None
    self_signed: bool
    trusted: bool | None
    name_ok: bool | None


@dataclass
class TlsObs:
    grade: str
    versions: dict[
        str, str
    ]  # tls1_3 tls1_2 tls1_1 tls1_0 -> offered|not_offered|unavailable|not_tested
    negotiated: dict[str, str]
    weak: dict[str, str]  # broken static_rsa -> same values as versions
    cert: CertFacts | None
    error: str | None
    limited: bool


@dataclass
class PortObs:
    port: int
    real_port: int
    state: str  # open | closed | filtered | skipped
    connect_ms: int | None = None
    service: str = "unknown"
    product: str | None = None
    version: str | None = None
    banner: str | None = None
    facts: dict[str, Any] = field(default_factory=dict)
    bind: str | None = None
    process: str | None = None
    http: HttpObs | None = None
    tls: TlsObs | None = None
    probed: set[str] = field(default_factory=set)  # names of the phases that touched the port
    custom: bool = False


@dataclass(frozen=True)
class Listener:
    ip: str
    port: int
    pid: int | None
    process: str | None
    bind: Bind
    own: str | None = None


@dataclass
class TargetObs:
    ip: str
    label: str
    ports: dict[int, PortObs]
    reachable: bool = True
    listeners: list[Listener] = field(default_factory=list)


@dataclass
class RateLimitObs:
    ip: str
    port: int
    scheme: str
    path: str
    outcome: str  # limited | headers_only | not_observed | stopped
    requests: int
    statuses: list[int]
    first_429_at: int | None
    headers: list[str]
    stop_reason: str | None


@dataclass
class ScanObs:
    targets: dict[str, TargetObs]
    rate_limit: RateLimitObs | None = None
    local_tls: dict[str, bool] | None = None


@dataclass(frozen=True)
class PhaseResult:
    status: Literal["ran", "partial", "skipped"]
    reason: str | None = None
    done: int = 0
    total: int = 0
