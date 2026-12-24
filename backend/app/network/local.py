"""This computer: its LAN addresses and its TCP listeners, read from the OS (no socket, no DNS).

psutil is the first source. macOS refuses `net_connections` to callers without root
(`psutil.AccessDenied`), so the listeners then come from `netstat -an -p tcp` plus the
listeners of every process this user may inspect (VibeScan's own always among them, with
process names); `netstat` printing nothing still leaves those. With neither there are no
listeners and the source is `None`. Every OS call goes through a module attribute so tests
replace it.
"""

import ipaddress
import re
import subprocess
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from typing import Any, Literal
from urllib.parse import urlsplit

import psutil

from app.config import Settings
from app.network.observations import Bind, Listener

ListenerSource = Literal["psutil", "netstat"]

VIRTUAL_ADAPTER = re.compile(r"(?i)^(vEthernet|docker|br-|veth|utun|awdl|llw|vmnet)")
MAX_LAN = 4
SELF_LABEL = "This computer"
OWN_VIBESCAN = "VibeScan"
OWN_OLLAMA = "Ollama (VibeScan's local AI)"


@dataclass(frozen=True)
class Interface:
    name: str
    ip: str


@dataclass(frozen=True)
class LocalView:
    lan: tuple[Interface, ...]
    listeners: tuple[Listener, ...]
    listeners_source: ListenerSource | None


def _process_name(pid: int) -> str | None:
    return psutil.Process(pid).name()


def _netstat() -> str:
    return subprocess.run(
        ["netstat", "-an", "-p", "tcp"], capture_output=True, text=True, timeout=10, check=False
    ).stdout


NET_CONNECTIONS = psutil.net_connections
PROCESS_ITER: Callable[[], Iterable[Any]] = psutil.process_iter
NET_IF_ADDRS = psutil.net_if_addrs
NET_IF_STATS = psutil.net_if_stats
PROCESS_NAME: Callable[[int], str | None] = _process_name
NETSTAT: Callable[[], str] = _netstat


def _ip(text: object) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    if not isinstance(text, str):
        return None
    try:
        return ipaddress.ip_address(text.split("%", 1)[0])
    except ValueError:
        return None


def _bind(ip: str) -> Bind:
    addr = _ip(ip)
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    return "loopback" if addr is not None and addr.is_loopback else "exposed"


def own_label(port: int, settings: Settings) -> str | None:
    if port == settings.port:
        return OWN_VIBESCAN
    try:
        parts = urlsplit(settings.ollama_url)
        ollama_port = parts.port or (443 if parts.scheme == "https" else 80)
    except ValueError:
        return None
    return OWN_OLLAMA if port == ollama_port else None


def _lan() -> tuple[Interface, ...]:
    try:
        addrs = NET_IF_ADDRS()
        stats = NET_IF_STATS()
    except (OSError, psutil.Error):
        return ()
    v4: list[Interface] = []
    v6: list[Interface] = []
    for name, snics in addrs.items():
        stat = stats.get(name)
        if stat is None or not stat.isup or VIRTUAL_ADAPTER.match(name):
            continue
        for snic in snics:
            addr = _ip(snic.address)
            if addr is None or addr.is_loopback or addr.is_link_local or addr.is_unspecified:
                continue
            found = Interface(name, str(addr))
            bucket = v4 if addr.version == 4 else v6
            if found not in bucket:
                bucket.append(found)
    return tuple((v4 + v6)[:MAX_LAN])


def _process(pid: int | None) -> str | None:
    if not pid:
        return None
    try:
        return PROCESS_NAME(pid)
    except (psutil.AccessDenied, psutil.NoSuchProcess):
        return None


def _collapse(
    rows: Iterable[tuple[str, int, int | None]], settings: Settings
) -> tuple[Listener, ...]:
    """One listener per port: IPv4 and IPv6 rows of one port collapse, an exposed bind wins."""
    best: dict[int, tuple[str, int | None, Bind]] = {}
    for ip, port, pid in rows:
        bind = _bind(ip)
        if port not in best:
            best[port] = (ip, pid, bind)
        elif bind == "exposed" and best[port][2] == "loopback":
            best[port] = (ip, pid or best[port][1], bind)
    return tuple(
        Listener(ip, port, pid or None, _process(pid), bind, own_label(port, settings))
        for port, (ip, pid, bind) in sorted(best.items())
    )


def _listen_rows(conns: Iterable[Any], pid: int | None = None) -> list[tuple[str, int, int | None]]:
    rows: list[tuple[str, int, int | None]] = []
    for conn in conns:
        if conn.status != psutil.CONN_LISTEN:
            continue
        ip, port = getattr(conn.laddr, "ip", None), getattr(conn.laddr, "port", None)
        if _ip(ip) is None or not isinstance(port, int):
            continue
        rows.append((ip, port, conn.pid if pid is None else pid))
    return rows


def _psutil_rows() -> list[tuple[str, int, int | None]]:
    return _listen_rows(NET_CONNECTIONS(kind="inet"))


def _visible_rows() -> list[tuple[str, int, int | None]]:
    """The listeners of every process this user may inspect; the others are skipped."""
    rows: list[tuple[str, int, int | None]] = []
    for proc in PROCESS_ITER():
        try:
            conns = proc.net_connections(kind="inet")
        except (psutil.AccessDenied, psutil.NoSuchProcess, psutil.ZombieProcess):
            continue
        rows += _listen_rows(conns, proc.pid)
    return rows


VISIBLE_LISTENERS: Callable[[], list[tuple[str, int, int | None]]] = _visible_rows


def parse_netstat(text: str) -> list[tuple[str, int]]:
    """`(ip, port)` of each LISTEN row of macOS `netstat -an -p tcp` (`*` = any address)."""
    found: list[tuple[str, int]] = []
    for line in text.splitlines():
        fields = line.split()
        if len(fields) < 6 or not fields[0].startswith("tcp") or fields[-1] != "LISTEN":
            continue
        host, sep, port = fields[3].rpartition(".")
        if not sep or not port.isdigit() or not 0 < int(port) <= 65535:
            continue
        if host == "*":
            host = "0.0.0.0" if fields[0] == "tcp4" else "::"
        addr = _ip(host)
        if addr is None:
            continue
        found.append((str(addr), int(port)))
    return found


def _netstat_rows() -> list[tuple[str, int, int | None]] | None:
    try:
        text = NETSTAT()
    except (OSError, subprocess.TimeoutExpired):
        return None
    if not text or not text.strip():
        return None
    return [(ip, port, None) for ip, port in parse_netstat(text)]


def local_view(settings: Settings) -> LocalView:
    source: ListenerSource | None = "psutil"
    try:
        rows: list[tuple[str, int, int | None]] | None = _psutil_rows()
    except psutil.AccessDenied:
        netstat, visible = _netstat_rows(), VISIBLE_LISTENERS()
        if netstat is None and not visible:
            return LocalView(_lan(), (), None)
        # Visible rows first: they carry the pid, so the process name survives the collapse.
        rows = visible + (netstat or [])
        source = "netstat" if netstat else "psutil"
    return LocalView(_lan(), _collapse(rows, settings), source)


def self_summary(view: LocalView) -> dict[str, Any]:
    """The `GET /api/network/self` body."""
    return {
        "label": SELF_LABEL,
        "addresses": [{"ip": i.ip, "interface": i.name} for i in view.lan],
        "listeners": len(view.listeners),
        "listeners_source": view.listeners_source,
    }
