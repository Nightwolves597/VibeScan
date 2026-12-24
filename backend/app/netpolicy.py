"""The one outbound gate (contract "Outbound policy", R68-R73).

`check_target` is pure: it judges a network target or an email domain without any I/O. The
caps, the kill switch, the close-on-cancel egress session and `log_egress` live here too, so
the network and email lanes share one policy while owning their own transports.

Import boundary (R73): `egress_session`, `kill_all` and `log_egress` are imported only by the
network and email code and by `app/api/system.py`; the pure names are importable anywhere.
"""

import asyncio
import ipaddress
import logging
import re
import threading
import time
from collections.abc import AsyncIterator, Callable, Mapping
from contextlib import AbstractAsyncContextManager, asynccontextmanager, suppress
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal, Protocol, cast

from app.config import Settings
from app.jobs.cancel import CancelToken
from app.jobs.events import EgressRow, ScanEvents
from app.textcheck import has_forbidden_controls

log = logging.getLogger("vibescan.netpolicy")

NetKind = Literal["network", "email"]
Scope = Literal["loopback", "private", "public"]
NET_KINDS: tuple[str, ...] = ("network", "email")
SCOPES: tuple[str, ...] = ("loopback", "private", "public")
REFUSAL_CODES = (
    "invalid",
    "not_a_host",
    "link_local",
    "metadata",
    "third_party",
    "hosted_platform",
    "reserved_name",
    "ip_literal",
)


@dataclass(frozen=True)
class Decision:
    allowed: bool
    reason_code: str  # allowed: "loopback" | "private" | "public" | "name_ok"
    needs_confirmation: bool  # True only for an allowed public network address


# --- refusal data (R69) -------------------------------------------------------------------------

DATA_DIR = Path(__file__).with_name("netpolicy_data")


def _load_list(name: str) -> frozenset[str]:
    lines = (DATA_DIR / name).read_text("utf-8").splitlines()
    return frozenset(s for line in lines if (s := line.strip()) and not s.startswith("#"))


THIRD_PARTY_DOMAINS = _load_list("third_party.txt")
HOSTING_SUFFIXES = _load_list("hosting_suffixes.txt")
METADATA_NAMES = frozenset(
    {"metadata", "metadata.google.internal", "instance-data", "instance-data.ec2.internal"}
)

_Net = ipaddress.IPv4Network | ipaddress.IPv6Network


def _nets(*cidrs: str) -> tuple[_Net, ...]:
    return tuple(ipaddress.ip_network(c) for c in cidrs)


# First match wins; anything left over is "public" (documentation ranges included).
IP_TABLE: tuple[tuple[str, tuple[_Net, ...]], ...] = (
    (
        "not_a_host",
        _nets(
            "0.0.0.0/8", "255.255.255.255/32", "224.0.0.0/4", "240.0.0.0/4", "::/128", "ff00::/8"
        ),
    ),
    ("link_local", _nets("169.254.0.0/16", "fe80::/10", "fd00:ec2::254/128")),
    ("loopback", _nets("127.0.0.0/8", "::1/128")),
    (
        "private",
        _nets("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7"),
    ),
    (
        "third_party",  # the big public DNS resolvers
        _nets(
            "8.8.8.8/32",
            "8.8.4.4/32",
            "1.1.1.1/32",
            "1.0.0.1/32",
            "9.9.9.9/32",
            "149.112.112.112/32",
            "208.67.222.222/32",
            "208.67.220.220/32",
            "2001:4860:4860::8888/128",
            "2001:4860:4860::8844/128",
            "2606:4700:4700::1111/128",
            "2606:4700:4700::1001/128",
            "2620:fe::fe/128",
            "2620:fe::9/128",
        ),
    ),
)

RESERVED_TLDS = frozenset(
    "local localhost test invalid example internal lan home corp intranet private onion alt".split()
)
RESERVED_SUFFIXES = ("home.arpa", "example.com", "example.net", "example.org")

_NETWORK_CHARS = re.compile(r"[a-z0-9.:-]+", re.ASCII)
_EMAIL_LABEL = re.compile(r"_?[a-z0-9-]+", re.ASCII)
EMAIL_NAME_MAX = 253
LABEL_MAX = 63

REFUSAL_COPY: dict[str, tuple[int, str, str]] = {
    "not_a_host": (403, "target_forbidden", "That is not a single device address"),
    "link_local": (
        403,
        "target_forbidden",
        "VibeScan never checks link-local or cloud metadata addresses",
    ),
    "metadata": (
        403,
        "target_forbidden",
        "VibeScan never checks link-local or cloud metadata addresses",
    ),
    "third_party": (
        403,
        "third_party_target",
        "This address belongs to a large online service, not to you",
    ),
    "hosted_platform": (
        403,
        "hosted_platform",
        "Sites on this hosting platform run on the hosting company's machines; "
        "VibeScan only checks machines you run yourself",
    ),
    "invalid": (422, "invalid_target", "Check the spelling"),
}


def _refused(code: str) -> Decision:
    return Decision(False, code, False)


def _normalise(target: str) -> str:
    """Lower-case, drop one trailing dot (names only matter here, never ports)."""
    text = target.lower()
    return text[:-1] if text.endswith(".") else text


def _ip_literal(text: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(text)
    except ValueError:
        return None


def _label_suffix_in(name: str, entries: frozenset[str] | tuple[str, ...]) -> bool:
    """True when `name` equals an entry or ends in "." + an entry (whole labels only)."""
    labels = name.split(".")
    return any(".".join(labels[i:]) in entries for i in range(len(labels)))


def _classify_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> Decision:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped  # judged by its IPv4 part
    for code, nets in IP_TABLE:
        if any(ip.version == net.version and ip in net for net in nets):
            return Decision(code in ("loopback", "private"), code, False)
    return Decision(True, "public", True)


def _check_network(target: str) -> Decision:
    text = _normalise(target)
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1]
        if ":" not in text:  # brackets belong to an IPv6 literal only
            return _refused("invalid")
    if not text or "%" in text or _NETWORK_CHARS.fullmatch(text) is None:
        return _refused("invalid")
    ip = _ip_literal(text)
    if ip is not None:
        return _classify_ip(ip)
    if "" in text.split("."):  # "google.com..", ".x": no spelling may slip past the lists
        return _refused("invalid")
    if text == "localhost" or text.endswith(".localhost"):
        return Decision(True, "loopback", False)
    if text in METADATA_NAMES:
        return _refused("metadata")
    if _label_suffix_in(text, THIRD_PARTY_DOMAINS):
        return _refused("third_party")
    if _label_suffix_in(text, HOSTING_SUFFIXES):
        return _refused("hosted_platform")
    # The caller resolves the name and refuses it when any resolved address is refused.
    return Decision(True, "name_ok", False)


def _email_label_ok(label: str, *, tld: bool) -> bool:
    if not 1 <= len(label) <= LABEL_MAX or _EMAIL_LABEL.fullmatch(label) is None:
        return False
    core = label[1:] if label.startswith("_") else label
    if core.startswith("-") or core.endswith("-"):
        return False
    return not tld or (core == label and not label.isdigit())


def _check_email(name: str) -> Decision:
    text = _normalise(name)
    bare = text[1:-1] if text.startswith("[") and text.endswith("]") else text
    if _ip_literal(bare) is not None:
        return _refused("ip_literal")
    labels = text.split(".")
    if (
        len(text) > EMAIL_NAME_MAX
        or len(labels) < 2
        or not all(_email_label_ok(lb, tld=False) for lb in labels[:-1])
        or not _email_label_ok(labels[-1], tld=True)
    ):
        return _refused("invalid")
    if labels[-1] in RESERVED_TLDS or _label_suffix_in(text, RESERVED_SUFFIXES):
        return _refused("reserved_name")
    return Decision(True, "public", False)


def check_target(kind: NetKind, target: str) -> Decision:
    """Judge a network target (host or IP) or an email domain; pure, no I/O.

    An unknown kind is a programming error (ValueError). A network name that passes is
    `name_ok`: the caller must resolve it and refuse it when any resolved address is refused.
    """
    if kind == "network":
        return _check_network(target)
    if kind == "email":
        return _check_email(target)
    raise ValueError(f"unknown outbound kind {kind!r}")


def scope_of(decision: Decision) -> Scope | None:
    code = decision.reason_code
    return cast(Scope, code) if code in SCOPES else None


def network_switch(settings: Settings, app_settings: Mapping[str, Any]) -> Decision:
    """The hard off (VIBESCAN_NETWORK_OFF) wins over the stored Settings switch."""
    if settings.network_off:
        return Decision(False, "hard_off", False)
    if app_settings.get("network_enabled", True) is not True:  # an odd stored value is off
        return Decision(False, "disabled", False)
    return Decision(True, "enabled", False)


def dns_live_allowed(app_settings: Mapping[str, Any]) -> bool:
    return app_settings.get("allow_dns_live") is True


# --- caps (R70; module-level so tests can lower them) -------------------------------------------


@dataclass(frozen=True)
class NetworkCaps:
    concurrency: int
    min_interval_s: float
    connect_timeout_s: float
    max_targets: int
    max_connections: int
    max_http: int
    max_http_in_flight: int
    max_tls: int
    max_tls_per_port: int = 8
    max_custom_ports: int = 20
    banner_bytes: int = 1024
    header_bytes: int = 16384
    body_bytes: int = 65536
    ratelimit_requests: int = 20
    ratelimit_spacing_s: float = 0.5
    wall_s: float = 180.0


NETWORK_CAPS: dict[Scope, NetworkCaps] = {
    "loopback": NetworkCaps(8, 0.0, 1.5, 5, 400, 150, 2, 32),
    "private": NetworkCaps(8, 0.010, 1.5, 1, 400, 150, 2, 32),
    "public": NetworkCaps(4, 0.050, 2.0, 1, 250, 100, 1, 24),
}


@dataclass(frozen=True)
class EmailCaps:
    max_domains: int = 5
    max_queries_per_scan: int = 120
    max_queries_per_domain: int = 40
    max_concurrency: int = 8
    wall_s: float = 60.0
    query_timeout_s: float = 3.0
    name_lifetime_s: float = 8.0
    attempts: int = 2
    tcp_timeout_s: float = 4.0
    spf_max_depth: int = 10
    spf_max_lookups: int = 10
    max_selectors: int = 24
    max_rua_auth: int = 2
    edns_payload: int = 1232


EMAIL_CAPS = EmailCaps()


# --- egress session (R71) -----------------------------------------------------------------------


class Closable(Protocol):
    def close(self) -> object: ...


class EgressDenied(Exception):
    """No more outbound traffic: opt_in_off | not_allowed | cap_reached | wall_exceeded |
    cancelled | killed."""

    def __init__(self, code: str, message: str = "") -> None:
        super().__init__(message or code)
        self.code = code
        self.message = message


class EgressSession:
    """Budget, pacing and the tracked sockets of one non-code scan.

    Closing is synchronous and thread-safe: `kill_all` may run off the event-loop thread.
    """

    def __init__(
        self,
        kind: NetKind,
        scan_id: str,
        *,
        cancel: CancelToken,
        limits: Mapping[str, int],
        concurrency: int,
        wall_s: float,
        min_interval_s: float,
        opt_in: Callable[[], bool] | None,
        clock: Callable[[], float],
    ) -> None:
        self.kind = kind
        self.scan_id = scan_id
        self.reason: str | None = None
        self._cancel = cancel
        self._limits = dict(limits)
        self._counts = dict.fromkeys(self._limits, 0)
        self._wall_s = wall_s
        self._min_interval_s = min_interval_s
        self._opt_in = opt_in
        self._clock = clock
        self._started = clock()
        self._slots = asyncio.Semaphore(concurrency)
        self._pace_lock = asyncio.Lock()
        self._next_at: float | None = None
        self._tracked: dict[int, Closable] = {}
        self._lock = threading.Lock()
        self._kill_reason: str | None = None
        self._ended = False

    def check(self) -> None:
        """Raise EgressDenied when the session is closed or the opt-in is off."""
        self._poll()
        if self.reason is not None:
            raise EgressDenied(self.reason, self._denied_message())
        if self._ended:
            raise EgressDenied("not_allowed", "the egress session has ended")
        if self._opt_in is not None and not self._opt_in():
            raise EgressDenied("opt_in_off", "the opt-in for this traffic is off")

    def count(self, what: str) -> None:
        with self._lock:
            limit = self._limits[what]  # a name missing from limits: KeyError
            if self._counts[what] >= limit:
                raise EgressDenied("cap_reached", f"{what} limit of {limit} reached")
            self._counts[what] += 1

    def remaining(self, what: str) -> int:
        with self._lock:
            return self._limits[what] - self._counts[what]

    async def pace(self) -> None:
        """Wait until min_interval_s after the previous pace() returned."""
        async with self._pace_lock:
            now = self._clock()
            if self._next_at is not None and now < self._next_at:
                await asyncio.sleep(self._next_at - now)
            self._next_at = max(self._clock(), self._next_at or 0.0) + self._min_interval_s

    def slot(self) -> AbstractAsyncContextManager[None]:
        return self._slots

    def track(self, obj: Closable) -> Closable:
        """Close `obj` on cancel, kill or exit; a closed session closes it at once and raises."""
        with self._lock:
            if self.reason is None and not self._ended:
                self._tracked[id(obj)] = obj
                return obj
        _close_quietly(obj)
        raise EgressDenied(self.reason or "not_allowed", self._denied_message())

    def untrack(self, obj: Closable) -> None:
        with self._lock:
            self._tracked.pop(id(obj), None)

    def _denied_message(self) -> str:
        if self.reason == "killed" and self._kill_reason:
            return f"stopped: {self._kill_reason}"
        return self.reason or "the egress session has ended"

    def _poll(self) -> None:
        if self.reason is not None:
            return
        if self._cancel.is_set():
            self._close("cancelled")
        elif self._clock() - self._started >= self._wall_s:
            self._close("wall_exceeded")

    def _kill(self, reason: str) -> bool:
        with self._lock:
            if self.reason is not None or self._ended:
                return False
            self._kill_reason = reason
        self._close("killed")
        return True

    def _close(self, reason: str | None) -> None:
        """Set `reason` once (None: plain exit) and close every tracked object."""
        with self._lock:
            if reason is not None and self.reason is None:
                self.reason = reason
            if reason is None:
                self._ended = True
            tracked, self._tracked = list(self._tracked.values()), {}
        for obj in tracked:
            _close_quietly(obj)


def _close_quietly(obj: Closable) -> None:
    try:
        obj.close()
    except Exception as exc:
        log.warning("Closing %r failed: %s", obj, exc)


# Keyed by id(session), never by (kind, scan_id): M5's API-time sessions all use scan_id ""
# and must coexist (R97).
_LIVE: dict[int, EgressSession] = {}
_LIVE_LOCK = threading.Lock()


async def _watch(session: EgressSession, poll_s: float) -> None:
    while session.reason is None:
        session._poll()
        if session.reason is not None:
            return
        await asyncio.sleep(poll_s)


@asynccontextmanager
async def egress_session(
    kind: NetKind,
    scan_id: str,
    *,
    cancel: CancelToken,
    limits: Mapping[str, int],
    concurrency: int,
    wall_s: float,
    min_interval_s: float = 0.0,
    opt_in: Callable[[], bool] | None = None,
    clock: Callable[[], float] = time.monotonic,
    poll_s: float = 0.25,
) -> AsyncIterator[EgressSession]:
    """A watcher polls every poll_s: cancel -> "cancelled", kill_all -> "killed", wall clock
    spent -> "wall_exceeded"; each closes every tracked object at once. Exit closes whatever is
    still tracked and unregisters the session."""
    if kind not in NET_KINDS:
        raise ValueError(f"unknown outbound kind {kind!r}")
    session = EgressSession(
        kind,
        scan_id,
        cancel=cancel,
        limits=limits,
        concurrency=concurrency,
        wall_s=wall_s,
        min_interval_s=min_interval_s,
        opt_in=opt_in,
        clock=clock,
    )
    with _LIVE_LOCK:
        _LIVE[id(session)] = session
    watcher = asyncio.create_task(_watch(session, poll_s))
    try:
        yield session
    finally:
        watcher.cancel()
        with suppress(asyncio.CancelledError):
            await watcher
        session._close(None)
        with _LIVE_LOCK:
            _LIVE.pop(id(session), None)


def kill_all(reason: str, *, kind: NetKind | None = None) -> int:
    """Close every live session (of `kind`, when given); returns how many were killed."""
    with _LIVE_LOCK:
        sessions = [s for s in _LIVE.values() if kind is None or s.kind == kind]
    killed = sum(1 for s in sessions if s._kill(reason))
    if killed:
        log.info("Stopped %d %s egress session(s): %s", killed, kind or "outbound", reason)
    return killed


def live_sessions() -> list[tuple[str, str]]:
    """One `(kind, scan_id)` per registered session, killed or not, until its block exits."""
    with _LIVE_LOCK:
        return [(s.kind, s.scan_id) for s in _LIVE.values()]


def reset_for_tests() -> None:
    """Kill and forget every session."""
    with _LIVE_LOCK:
        sessions = list(_LIVE.values())
        _LIVE.clear()
    for s in sessions:
        s._kill("reset")


# --- egress events (R72) ------------------------------------------------------------------------

EGRESS_MESSAGE_MAX = 200
WARN_OUTCOMES = ("denied", "cap_reached", "closed_by_policy")
_REPLACEMENT = "�"


def _escape(text: str) -> str:
    return "".join(_REPLACEMENT if has_forbidden_controls(ch) else ch for ch in text)


def _address(host: str, port: int | None) -> str:
    shown = f"[{host}]" if ":" in host and not host.startswith("[") else host
    return shown if port is None else f"{shown}:{port}"


def egress_row(
    host: str,
    port: int | None,
    proto: str,
    *,
    outcome: str,
    phase: str,
    ms: int | None = None,
    detail: str = "",
    level: str | None = None,
) -> EgressRow:
    address = _escape(_address(host, port))
    message = f"{proto} {address} → {outcome}"
    if ms is not None:
        message += f" ({ms} ms)"
    if detail:
        message += f" · {detail}"
    return EgressRow(
        phase=phase,
        level=level or ("warn" if outcome in WARN_OUTCOMES else "info"),
        message=_escape(message[:EGRESS_MESSAGE_MAX]),
        address=address,
    )


def log_egress(
    events: ScanEvents,
    kind: NetKind,
    host: str,
    port: int | None,
    proto: str,
    *,
    outcome: str,
    purpose: str,
    ms: int | None = None,
    detail: str = "",
    level: str | None = None,
) -> None:
    """Write one egress event (phase = the events' current phase, else `purpose`)."""
    if kind not in NET_KINDS:
        raise ValueError(f"unknown outbound kind {kind!r}")
    row = egress_row(
        host,
        port,
        proto,
        outcome=outcome,
        phase=events.phase or purpose,
        ms=ms,
        detail=detail,
        level=level,
    )
    events.egress([row])
