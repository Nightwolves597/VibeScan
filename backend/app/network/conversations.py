"""The services phase (`net_services`): passive banners, then one fixed identification exchange.

Per open planned port, at most one connection (spec §6.3, §6.4):

- never-send and connect-only ports get none (the ports phase already connected once);
- speaks-first ports (TLS ones, 465/993/995, inside a `CERT_NONE` context that is not counted
  as a TLS check) have their greeting read with nothing written first, up to `BANNER_BYTES` or
  `BANNER_TIMEOUT_S`; a greeting that never comes records `facts["silent"] = True`;
- the port's exchange from `EXCHANGES` (its plan `id_probe`) follows when the greeting showed
  the expected protocol, and is sent at once on a silent-first port (5432, 6379, 11211);
- custom ports and listener ports outside the plan get the passive read only.

Every reply read stops at `BANNER_BYTES`, at the end of the reply or after `BANNER_TIMEOUT_S`.
A peer that resets after a goodbye (Windows reports WinError 10054 instead of EOF) simply ends
the reply. HTTP-speaking identification probes (`http:` / `tls_http:`) belong to the HTTP
phase. A cap or the wall clock stops the phase (`partial`); cancel and kill propagate.
"""

from __future__ import annotations

import asyncio
import re
import ssl
from collections.abc import Awaitable, Callable, Iterable
from typing import Any

from app.netpolicy import EgressDenied
from app.network import transport
from app.network.banners import (
    BANNER_BYTES,
    BANNER_TIMEOUT_S,
    NAME_MAX,
    banner_complete,
    identify_banner,
    parse_banner,
    sanitise,
)
from app.network.observations import (
    NetScanPlan,
    PhaseResult,
    PlannedPort,
    PortObs,
    Progress,
    ScanObs,
)
from app.network.ports import NEVER_SEND_PORTS, PortSpec
from app.network.transport import NetTransport, Stream

PHASE = "net_services"
PG_SSL_REQUEST = bytes.fromhex("0000000804d2162f")

# The protocol a speaks-first port's greeting must show before its exchange is sent.
EXPECTED_SERVICE = {
    "ftp_feat": "ftp",
    "smtp_ehlo": "smtp",
    "pop3_capa": "pop3",
    "imap_capability": "imap",
}
_PASSIVE_FAMILIES = frozenset({"custom", "listener"})
_STOP_REASONS = {"cap_reached": "cap_reached", "wall_exceeded": "time_limit"}
_FINAL_REPLY = re.compile(rb"(?:^|\n)\d{3}(?: [^\n]*)?\r?\n$")  # an FTP/SMTP final reply line

Exchange = Callable[[Stream, PortObs], Awaitable[None]]


def _noop(_fraction: float) -> None:
    return None


async def read_reply(
    stream: Stream,
    complete: Callable[[bytes], bool],
    *,
    cap: int = BANNER_BYTES,
    timeout: float = BANNER_TIMEOUT_S,
) -> bytes:
    """Read until `complete(data)`, `cap` bytes, EOF, a reset or `timeout` seconds."""
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    data = b""
    while len(data) < cap and not complete(data):
        left = deadline - loop.time()
        if left <= 0:
            break
        try:
            chunk = await stream.read(cap - len(data), timeout=left)
        except (TimeoutError, ConnectionError):
            break
        if not chunk:
            break
        data += chunk
    return data


def _lines(data: bytes) -> list[str]:
    return [line.strip() for line in data.decode("latin-1").splitlines() if line.strip()]


def _final_reply(data: bytes) -> bool:
    """An FTP/SMTP reply whose last line is `NNN text` (not a `NNN-` continuation)."""
    return _FINAL_REPLY.search(data) is not None


def _line_reply(data: bytes) -> bool:
    return data.endswith(b"\n")


def _pop3_reply(data: bytes) -> bool:
    """`-ERR …` is one line; `+OK` opens a list that ends with a lone `.`."""
    if data.startswith(b"-"):
        return _line_reply(data)
    return data.endswith(b"\n.\r\n") or data.endswith(b"\n.\n")


def _tagged(tag: bytes) -> Callable[[bytes], bool]:
    def done(data: bytes) -> bool:
        return re.search(rb"(?:^|\n)" + re.escape(tag) + rb" [^\n]*\n$", data) is not None

    return done


def _code(data: bytes) -> int | None:
    found = re.search(rb"(?:^|\n)(\d{3})(?: [^\n]*)?\r?\n$", data)
    return int(found.group(1)) if found else None


async def _goodbye(stream: Stream, command: bytes, complete: Callable[[bytes], bool]) -> None:
    await stream.write(command)
    await read_reply(stream, complete)


async def ftp_feat(stream: Stream, port: PortObs) -> None:
    """`FEAT` → `AUTH TLS` offered or not; then `QUIT`."""
    await stream.write(b"FEAT\r\n")
    reply = await read_reply(stream, _final_reply)
    code = _code(reply)
    if code is not None and (200 <= code < 300 or 500 <= code < 600):
        offered = any(
            line.upper().startswith("AUTH") and "TLS" in line.upper() for line in _lines(reply)
        )
        port.facts["auth_tls"] = offered and code < 300
    await _goodbye(stream, b"QUIT\r\n", _final_reply)


async def smtp_ehlo(stream: Stream, port: PortObs) -> None:
    """`EHLO vibescan.invalid` → STARTTLS and the AUTH mechanisms offered before TLS; `QUIT`."""
    await stream.write(b"EHLO vibescan.invalid\r\n")
    reply = await read_reply(stream, _final_reply)
    if _code(reply) == 250:
        keywords = [line[4:].strip().upper() for line in _lines(reply) if line[:3] == "250"]
        mechs: list[str] = []
        for keyword in keywords:
            if keyword.startswith(("AUTH ", "AUTH=")):
                for raw in keyword[5:].split():
                    mech = sanitise(raw.encode("latin-1"))[:NAME_MAX]
                    if mech not in mechs:
                        mechs.append(mech)
        port.facts["starttls"] = "STARTTLS" in keywords
        port.facts["auth_mechs"] = mechs
        port.facts["auth_clear"] = bool(mechs)
    await _goodbye(stream, b"QUIT\r\n", _final_reply)


async def pop3_capa(stream: Stream, port: PortObs) -> None:
    """`CAPA` → `STLS` offered or not; then `QUIT`."""
    await stream.write(b"CAPA\r\n")
    reply = await read_reply(stream, _pop3_reply)
    if reply.startswith(b"+OK") and _pop3_reply(reply):
        port.facts["stls"] = any(line.upper() == "STLS" for line in _lines(reply)[1:])
    elif reply.startswith(b"-ERR"):
        port.facts["stls"] = False  # no CAPA, so no STLS either (RFC 2595)
    await _goodbye(stream, b"QUIT\r\n", _line_reply)


async def imap_capability(stream: Stream, port: PortObs) -> None:
    """`a1 CAPABILITY` → STARTTLS and LOGINDISABLED; then `a2 LOGOUT`."""
    await stream.write(b"a1 CAPABILITY\r\n")
    reply = await read_reply(stream, _tagged(b"a1"))
    if re.search(rb"(?:^|\n)a1 OK", reply):
        caps: set[str] = set()
        for line in _lines(reply):
            if line.upper().startswith("* CAPABILITY "):
                caps.update(line.upper().split()[2:])
        port.facts["starttls"] = "STARTTLS" in caps
        port.facts["logindisabled"] = "LOGINDISABLED" in caps
    await _goodbye(stream, b"a2 LOGOUT\r\n", _tagged(b"a2"))


async def pg_sslrequest(stream: Stream, port: PortObs) -> None:
    """The 8-byte SSLRequest → one byte, `S` (TLS available) or `N`; then close."""
    await stream.write(PG_SSL_REQUEST)
    reply = await read_reply(stream, lambda data: len(data) >= 1, cap=1)
    if reply in (b"S", b"N"):
        port.facts["pg_ssl"] = reply.decode("ascii")


async def redis_ping(stream: Stream, port: PortObs) -> None:
    """Inline `PING` → `+PONG` (no auth), `-NOAUTH`, `-DENIED` (protected mode) or other."""
    await stream.write(b"PING\r\n")
    reply = await read_reply(stream, _line_reply)
    if not reply:
        return
    if reply.startswith(b"+PONG"):
        port.facts["redis"] = "pong"
    elif reply.startswith(b"-NOAUTH"):
        port.facts["redis"] = "noauth"
    elif reply.startswith(b"-DENIED"):
        port.facts["redis"] = "denied"
    else:
        port.facts["redis"] = "other"


async def memcached_version(stream: Stream, port: PortObs) -> None:
    """`version` → `VERSION x`: the server answers without authentication."""
    await stream.write(b"version\r\n")
    reply = await read_reply(stream, _line_reply)
    if reply.startswith(b"VERSION "):
        version = sanitise(reply[8:].strip())[:NAME_MAX]
        if version:
            port.facts["memcached_version"] = version


EXCHANGES: dict[str, Exchange] = {
    "ftp_feat": ftp_feat,
    "smtp_ehlo": smtp_ehlo,
    "pop3_capa": pop3_capa,
    "imap_capability": imap_capability,
    "pg_sslrequest": pg_sslrequest,
    "redis_ping": redis_ping,
    "memcached_version": memcached_version,
}


def banner_tls_context() -> ssl.SSLContext:
    """TLS for reading a mail greeting: no verification (the TLS phase judges certificates)."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def _passive(spec: PortSpec) -> bool:
    return spec.custom or spec.family in _PASSIVE_FAMILIES


def _eligible(spec: PortSpec) -> bool:
    """Whether this phase connects to the port at all."""
    if spec.connect_only or spec.port in NEVER_SEND_PORTS:
        return False
    if _passive(spec) or spec.speaks_first:
        return True
    return spec.id_probe in EXCHANGES


def _record_banner(port: PortObs, spec: PortSpec, data: bytes) -> str | None:
    """Store what the greeting says; returns the service a rule positively identified.

    None when the port was silent or no rule recognised the greeting: the plan's service
    name, which `parse_banner` falls back to, never counts as an identification.
    """
    if not data:
        port.banner = None
        port.facts["silent"] = True
        return None
    identified = identify_banner(spec.service, data)
    found = identified if identified is not None else parse_banner(spec.service, data)
    port.banner = found.banner
    if found.product is not None:
        port.product = found.product
    if found.version is not None:
        port.version = found.version
    port.facts.update(found.facts)
    if port.service == "unknown" or found.service == "telnet":
        port.service = found.service
    return identified.service if identified is not None else None


async def _converse(
    t: NetTransport, plan: NetScanPlan, planned: PlannedPort, port: PortObs
) -> None:
    spec = planned.spec
    tls = spec.tls and spec.speaks_first and not _passive(spec)
    exchange = None if _passive(spec) else EXCHANGES.get(spec.id_probe or "")
    kwargs: dict[str, Any] = {}
    if tls:
        kwargs = {
            "ssl_ctx": banner_tls_context(),
            "server_hostname": plan.host,
            "timeout": t.caps.connect_timeout_s + transport.TLS_HANDSHAKE_TIMEOUT_S,
        }
    async with t.connect(
        planned.ip, planned.real_port, purpose="banner", count_tls=False, **kwargs
    ) as stream:
        port.probed.add(PHASE)
        if spec.speaks_first or _passive(spec):
            identified = _record_banner(port, spec, await read_reply(stream, banner_complete))
            if exchange is None or identified != EXPECTED_SERVICE.get(spec.id_probe or ""):
                return
        if exchange is not None:
            t.check()  # cancelled or killed while reading the greeting: send nothing more
            await exchange(stream, port)


def _work(plan: NetScanPlan, obs: ScanObs) -> Iterable[tuple[PlannedPort, PortObs]]:
    for planned in plan.ports:
        target = obs.targets.get(planned.ip)
        port = target.ports.get(planned.spec.port) if target is not None else None
        if port is not None and port.state == "open" and _eligible(planned.spec):
            yield planned, port


async def run_services(
    t: NetTransport, plan: NetScanPlan, obs: ScanObs, *, progress: Progress = _noop
) -> PhaseResult:
    """Read banners and send the fixed identification requests to every eligible open port."""
    if not plan.probes.banners:
        return PhaseResult("skipped", "probe_off")
    work = list(_work(plan, obs))
    total = len(work)
    if total == 0:
        return PhaseResult("ran", None, 0, 0)
    pending = iter(work)
    stop: str | None = None
    finished = 0
    probed = 0

    async def one(planned: PlannedPort, port: PortObs) -> bool:
        nonlocal stop
        if stop is not None:
            return False
        try:
            await _converse(t, plan, planned, port)
        except EgressDenied as exc:
            reason = _STOP_REASONS.get(exc.code)
            if reason is None:
                raise  # cancelled, killed, not_allowed: the scan ends
            stop = stop or reason
            return False
        except OSError:  # refused, reset, timed out or a TLS error: keep what was learnt
            port.probed.add(PHASE)
        return True

    async def worker() -> None:
        nonlocal finished, probed
        for planned, port in pending:  # shared by every worker: each port is taken once
            if await one(planned, port):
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
    if stop is not None:
        return PhaseResult("partial", stop, probed, total)
    return PhaseResult("ran", None, probed, total)
