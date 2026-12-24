"""The live resolver (spec §6): capped `dnspython` wire queries inside a netpolicy egress session.

`run_live` asks the PC's own resolver for the fixed names of each domain (spec §6.3 query plan)
and fills a list of `RecordObs`; it evaluates nothing. Every packet passes the shared session
first (`check()`, the scan budget `count("queries")`, this module's per-domain budget, then a
concurrency slot), runs as a task the session can close on cancel, kill or wall clock (Plan
decision 5), and ends in exactly one `netpolicy.log_egress` row. Names refused by the email
rules never leave the process.

Only the calls of spec §6.1 are used: `dns.message.make_query`, absolute names, the async UDP
and TCP queries, the rdatatype / rcode / flags / exception helpers, and the resolver class in
`discover_resolvers()` to read its nameservers. Each UDP query goes through a datagram endpoint
connected to the resolver (`remote_addr`), so the shared no-real-network guard sees its
destination on every OS (R100), and the kernel drops datagrams from anyone else.
"""

import asyncio
import ipaddress
import re
import secrets
import time
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import asdict, dataclass, field
from functools import partial
from typing import Any

import dns.asyncbackend
import dns.asyncquery
import dns.exception
import dns.flags
import dns.message
import dns.name
import dns.rcode
import dns.rdatatype
import dns.resolver
from sqlalchemy.orm import Session, sessionmaker

from app import netpolicy
from app.config import Settings
from app.db.settings_store import read_settings
from app.email.dkim import parse_dkim, usable
from app.email.dmarc import looks_like_dmarc, parse_dmarc, rua_domains
from app.email.model import MAX_VALUE_CHARS, RecordObs, RecordType
from app.email.names import (
    REFUSAL_TEXT,
    NameRefused,
    is_under,
    normalise_target,
    owner_name,
    registrable,
    valid_selector,
)
from app.email.selectors import selector_order
from app.email.spf import SpfRecord, include_targets, is_spf, parse_spf
from app.jobs.cancel import CancelToken, ScanCancelled
from app.jobs.events import ScanEvents

PHASE = "dns"
DNS_PORT = 53
TEST_RESOLVER_IP = "127.0.0.1"
MAX_RESOLVERS = 3
MAX_RRS = 50
MAX_CNAME_CHAIN = 8
MAX_PRIVATE_WARNINGS = 10
MAX_DIAGNOSTIC_QUERIES = 120
USABLE_KEYS_ENOUGH = 2
STEPS_PER_DOMAIN = 6
_GRACE_S = 0.5  # a query task gets this long past its own timeout before it is cancelled

NO_RESOLVER_TEXT = "VibeScan could not find this PC's DNS resolver"
NO_RESOLVER_HINT = "Check your network connection, or paste the records instead"

CUT_NOTE = "answer cut"
PRIVATE_NOTE = "a private name"
TIMED_OUT = "timed out"
UNREACHABLE = "no answer from this resolver"
LIMIT_NOTE = "not looked up: limit reached"
_NOT_SENT: dict[str, str] = {
    "cap_reached": LIMIT_NOTE,
    "domain_cap": LIMIT_NOTE,
    "opt_in_off": "not looked up: live lookups were turned off",
    "wall_exceeded": "not looked up: time limit reached",
}
_STOPPED_NOTE = "not looked up: live lookups were stopped"
_CLOSED_NOTE = "stopped before the answer came"

# A packet's outcome -> the egress level and the note of a failed record.
_INFO_OUTCOMES = frozenset(("ok", "nxdomain", "nodata", "truncated"))
_RETRY_OUTCOMES = frozenset(("timeout", "unreachable"))

# The tag a value must carry to count as that record (lenient, like the pasted reader).
_DKIM_VERSION = re.compile(r"[ \t]*v[ \t]*=[ \t]*DKIM1", re.IGNORECASE)
_DKIM_KEY_TAG = re.compile(r"(?:^|;)[ \t]*[pk][ \t]*=")
_STS_VERSION = re.compile(r"[ \t]*v[ \t]*=[ \t]*STSv1", re.IGNORECASE)
_TLSRPT_VERSION = re.compile(r"[ \t]*v[ \t]*=[ \t]*TLSRPTv1", re.IGNORECASE)
_BIMI_VERSION = re.compile(r"[ \t]*v[ \t]*=[ \t]*BIMI1", re.IGNORECASE)

Keep = Callable[[str], bool]


def _is_dkim(value: str) -> bool:
    return _DKIM_VERSION.match(value) is not None or _DKIM_KEY_TAG.search(value) is not None


def _tagged(pattern: re.Pattern[str]) -> Keep:
    return lambda value: pattern.match(value) is not None


# --- resolvers and the opt-in ------------------------------------------------------------------


@dataclass(frozen=True)
class Resolver:
    ip: str
    port: int = DNS_PORT

    @property
    def label(self) -> str:
        if self.port == DNS_PORT:
            return self.ip
        return f"[{self.ip}]:{self.port}" if ":" in self.ip else f"{self.ip}:{self.port}"


class NoResolver(Exception):
    """No nameserver could be read from this PC's configuration."""


def _ip(text: str) -> bool:
    try:
        ipaddress.ip_address(text)  # an IPv6 zone ("fe80::1%en0") is kept as text
    except ValueError:
        return False
    return True


def _nameserver(entry: object) -> tuple[str, int] | None:
    """A configured nameserver as `(ip, port)`; None for anything but plain DNS to an IP
    (a DNS-over-HTTPS URL, for one)."""
    if isinstance(entry, str):
        return (entry, DNS_PORT) if _ip(entry) else None
    address, port = getattr(entry, "address", None), getattr(entry, "port", DNS_PORT)
    if type(entry).__name__ != "Do53Nameserver" or not isinstance(address, str):
        return None
    if not _ip(address):
        return None
    return address, port if isinstance(port, int) else DNS_PORT


def discover_resolvers(settings: Settings) -> list[Resolver]:
    """At most 3 nameservers of this PC, in order, each once (spec §6.2); reads config only.

    With `dns_resolver_for_tests` set, that loopback resolver is the only one and nothing else
    is read. Raising or finding none is `NoResolver`.
    """
    if settings.dns_resolver_for_tests is not None:
        port = int(settings.dns_resolver_for_tests.rpartition(":")[2])
        return [Resolver(TEST_RESOLVER_IP, port)]
    try:
        configured = list(dns.resolver.Resolver(configure=True).nameservers)
    except Exception as exc:
        raise NoResolver(NO_RESOLVER_TEXT) from exc
    out: list[Resolver] = []
    for entry in configured:
        found = _nameserver(entry)
        if found is not None and Resolver(*found) not in out:
            out.append(Resolver(*found))
    if not out:
        raise NoResolver(NO_RESOLVER_TEXT)
    return out[:MAX_RESOLVERS]


class OptIn:
    """`dns_live_allowed(read_settings(sf))`, read again at most every `ttl_s` (R96).

    Calling it returns the cached value only; `refresh()` reads the settings in a worker thread
    (no database work on the event loop, spec §9.2), and the run awaits it before each
    `session.check()`. Before the first refresh the value is False.
    """

    def __init__(
        self,
        sf: sessionmaker[Session],
        *,
        ttl_s: float = 1.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._sf = sf
        self._ttl_s = ttl_s
        self._clock = clock
        self._read_at: float | None = None
        self._value = False
        self._lock: asyncio.Lock | None = None

    def __call__(self) -> bool:
        return self._value

    def _stale(self) -> bool:
        return self._read_at is None or self._clock() - self._read_at >= self._ttl_s

    def _read(self) -> bool:
        return netpolicy.dns_live_allowed(read_settings(self._sf))

    async def refresh(self) -> None:
        """Read the setting again when the cached value is older than `ttl_s`."""
        if not self._stale():
            return
        if self._lock is None:
            self._lock = asyncio.Lock()
        async with self._lock:
            if self._stale():  # another query may have refreshed it meanwhile
                now = self._clock()
                self._value = await asyncio.to_thread(self._read)
                self._read_at = now


def random_label() -> str:
    """The first label of the wildcard probe name (16 hex digits)."""
    return secrets.token_hex(8)


# --- results -----------------------------------------------------------------------------------


@dataclass(frozen=True)
class QueryLog:
    """One packet sent: what was asked, where, and how it ended."""

    qname: str
    qtype: str
    transport: str
    resolver: str
    rcode: str | None
    answers: int
    ms: int
    outcome: str


@dataclass
class LiveResult:
    records: list[RecordObs] = field(default_factory=list)
    queries: list[QueryLog] = field(default_factory=list)
    capped: bool = False
    denied: int = 0
    stopped: str | None = None
    wall_s: float = 0.0
    wildcard: dict[str, bool] = field(default_factory=dict)
    selectors_tried: dict[str, int] = field(default_factory=dict)
    refused: list[str] = field(default_factory=list)

    def diagnostic(self, resolvers: Sequence[Resolver]) -> dict[str, object]:
        """The `dns` entry of the scan's diagnostics (spec §6.4)."""
        return {
            "resolvers": [r.label for r in resolvers],
            "queries": [asdict(q) for q in self.queries[:MAX_DIAGNOSTIC_QUERIES]],
            "capped": self.capped,
            "denied": self.denied,
            "wall_s": self.wall_s,
        }

    def dns_block(self, resolvers: Sequence[Resolver]) -> dict[str, object]:
        """The `dns` part of `summary.email`."""
        return {
            "resolvers": [r.label for r in resolvers],
            "queries": len(self.queries),
            "capped": self.capped,
            "wall_s": self.wall_s,
        }


# --- one packet --------------------------------------------------------------------------------


class _Datagrams(asyncio.DatagramProtocol):
    def __init__(self) -> None:
        self.queue: asyncio.Queue[bytes | BaseException] = asyncio.Queue()

    def datagram_received(self, data: bytes, addr: Any) -> None:
        self.queue.put_nowait(data)

    def error_received(self, exc: Exception) -> None:  # an ICMP unreachable, on every OS
        self.queue.put_nowait(exc)

    def connection_lost(self, exc: Exception | None) -> None:
        self.queue.put_nowait(exc if exc is not None else EOFError("the endpoint closed"))


class _ConnectedUdp(dns.asyncbackend.DatagramSocket):
    """A datagram endpoint connected to one resolver, in the shape the UDP query expects.

    Only the peer can answer a connected endpoint, so every reply is reported as coming from
    the destination the query named.
    """

    def __init__(self, transport: asyncio.DatagramTransport, protocol: _Datagrams) -> None:
        raw = transport.get_extra_info("socket")
        super().__init__(raw.family, raw.type)
        self._transport = transport
        self._protocol = protocol
        self._peer: Any = None

    async def sendto(self, what: bytes, destination: Any, timeout: float | None) -> int:
        self._peer = destination
        self._transport.sendto(what)
        return len(what)

    async def recvfrom(self, size: int, timeout: float | None) -> tuple[bytes, Any]:
        try:
            item = await asyncio.wait_for(self._protocol.queue.get(), timeout)
        except TimeoutError:
            raise dns.exception.Timeout(timeout=timeout) from None
        if isinstance(item, BaseException):
            raise item
        return item, self._peer

    async def close(self) -> None:
        self._transport.close()


async def _udp(q: dns.message.Message, resolver: Resolver, timeout: float) -> dns.message.Message:
    loop = asyncio.get_running_loop()
    transport, protocol = await loop.create_datagram_endpoint(
        _Datagrams, remote_addr=(resolver.ip, resolver.port)
    )
    try:
        return await dns.asyncquery.udp(
            q,
            resolver.ip,
            timeout=timeout,
            port=resolver.port,
            ignore_unexpected=True,
            ignore_errors=True,  # a reply with the wrong id or question is skipped
            sock=_ConnectedUdp(transport, protocol),
        )
    finally:
        transport.close()


async def _tcp(q: dns.message.Message, resolver: Resolver, timeout: float) -> dns.message.Message:
    return await dns.asyncquery.tcp(q, resolver.ip, timeout=timeout, port=resolver.port)


class _TaskCloser:
    """Closing it cancels the query task from any thread (Plan decision 5)."""

    def __init__(self, task: asyncio.Task[dns.message.Message]) -> None:
        self._task = task
        self._loop = task.get_loop()

    def close(self) -> None:
        self._loop.call_soon_threadsafe(self._task.cancel)


@dataclass
class _Packet:
    """One packet's end. `denied` set: nothing was sent; `closed` set: the session closed it."""

    denied: str | None = None
    closed: str | None = None
    outcome: str = ""
    note: str | None = None
    values: tuple[str, ...] = ()
    owner: str | None = None
    cut: bool = False
    answers: int = 0  # RRs of the type in the reply, before any cut
    query: dict[str, object] | None = None


@dataclass
class _Answer:
    """What one name/type lookup produced; `state` "not_sent" when no packet went out."""

    state: str
    values: tuple[str, ...] = ()
    note: str | None = None
    query: dict[str, object] | None = None
    sent: bool = False


def _value(rd: Any, rdtype: int) -> str:
    if rdtype == dns.rdatatype.TXT:
        return b"".join(rd.strings).decode("utf-8", "replace")
    if rdtype == dns.rdatatype.MX:
        host = rd.exchange.to_text().lower()
        return f"{rd.preference} {host if host == '.' else host.removesuffix('.')}"
    return rd.to_text()


def _read_answer(reply: dns.message.Message, qname: str, rdtype: int) -> _Packet:
    """A NOERROR reply: the RRs of `rdtype` at the end of any CNAME chain."""
    owner = dns.name.from_text(qname, origin=dns.name.root)
    sets = {(rrset.name, rrset.rdtype): rrset for rrset in reply.answer}
    for _ in range(MAX_CNAME_CHAIN):
        alias = sets.get((owner, dns.rdatatype.CNAME))
        if alias is None or rdtype == dns.rdatatype.CNAME:
            break
        owner = next(iter(alias)).target
    rrset = sets.get((owner, rdtype))
    final = owner.to_text(omit_final_dot=True).lower()
    via = final if final != qname else None
    qtype = dns.rdatatype.to_text(rdtype)
    if not rrset:
        return _Packet(outcome="nodata", note=f"no {qtype} record", owner=via)
    values = [_value(rd, rdtype) for rd in rrset]
    count = len(values)
    cut = count > MAX_RRS or any(len(v) > MAX_VALUE_CHARS for v in values)
    kept = tuple(v[:MAX_VALUE_CHARS] for v in values[:MAX_RRS])
    text = "1 record" if count == 1 else f"{count} records"
    return _Packet(outcome="ok", note=text, values=kept, owner=via, cut=cut, answers=count)


def _classify(reply: dns.message.Message, qname: str, rdtype: int, transport: str) -> _Packet:
    rcode = reply.rcode()
    if transport == "udp" and reply.flags & dns.flags.TC:
        return _Packet(outcome="truncated", note="answer cut, retrying over TCP")
    if rcode == dns.rcode.NOERROR:
        return _read_answer(reply, qname, rdtype)
    if rcode == dns.rcode.NXDOMAIN:
        return _Packet(outcome="nxdomain", note="no such name")
    if rcode == dns.rcode.SERVFAIL:
        return _Packet(outcome="servfail", note="SERVFAIL")
    if rcode == dns.rcode.REFUSED:
        return _Packet(outcome="refused", note="REFUSED")
    return _Packet(outcome="error", note=dns.rcode.to_text(rcode))


def _failure(exc: BaseException) -> _Packet:
    if isinstance(exc, dns.exception.Timeout | TimeoutError):
        return _Packet(outcome="timeout", note=TIMED_OUT)
    if isinstance(exc, OSError | EOFError):  # ConnectionResetError: Windows ICMP unreachable
        return _Packet(outcome="unreachable", note=UNREACHABLE)
    if isinstance(exc, dns.exception.DNSException):
        return _Packet(outcome="error", note="unreadable answer")
    raise exc


def _seconds(value: float) -> str:
    return f"{value:g}"


# --- the run -----------------------------------------------------------------------------------


@dataclass
class _Domain:
    name: str
    packets: int = 0
    capped: bool = False


class _Run:
    def __init__(
        self,
        *,
        caps: netpolicy.EmailCaps,
        session: netpolicy.EgressSession,
        events: ScanEvents,
        resolvers: Sequence[Resolver],
        cancel: CancelToken,
        selectors: Mapping[str, Sequence[str]],
        header_selectors: Mapping[str, Sequence[str]],
        providers: Sequence[str],
        progress: Callable[[int, int], None] | None,
        total_steps: int,
        refresh: Callable[[], Awaitable[None]] | None = None,
    ) -> None:
        self.caps = caps
        self.session = session
        self.events = events
        self.resolvers = list(resolvers)
        self.cancel = cancel
        self.selectors = selectors
        self.header_selectors = header_selectors
        self.providers = tuple(providers)
        self.progress = progress
        self.total_steps = total_steps
        self.steps = 0
        self.res = LiveResult()
        self.sent = 0
        self.pairs: set[tuple[str, str]] = set()
        self.cache: dict[tuple[str, int], _Answer] = {}
        self.private_shown = 0
        self.private_more = 0
        self.refresh = refresh
        # Event writes wait here and are flushed in a worker thread (spec §9.2), in order.
        self.pending: list[Callable[[], object]] = []
        self.flush_lock = asyncio.Lock()

    # -- events and stops --

    def warn(self, message: str) -> None:
        self.pending.append(partial(self.events.log, PHASE, message, level="warn"))

    async def flush(self) -> None:
        """Write the buffered egress rows and plain events off the event loop, in order."""
        async with self.flush_lock:
            if not self.pending:
                return
            calls, self.pending = self.pending, []
            await asyncio.to_thread(_drain, calls)

    def check_cancel(self) -> None:
        if self.cancel.is_set():
            raise ScanCancelled()

    async def step_done(self) -> None:
        self.check_cancel()
        self.steps += 1
        await self.flush()
        if self.progress is not None:
            await asyncio.to_thread(self.progress, self.steps, self.total_steps)

    def stop(self, code: str) -> None:
        """The first scan-wide stop wins; each writes one plain warn event (cancel: none)."""
        if self.res.stopped is not None:
            return
        self.res.stopped = code
        if code == "cap_reached":
            self.res.capped = True
            self.warn(
                f"Stopped after {self.caps.max_queries_per_scan} DNS lookups "
                "(the limit for one check)"
            )
        elif code == "opt_in_off":
            self.warn(
                f"Live DNS lookups were turned off in Settings; stopped after {self.sent} lookups"
            )
        elif code == "wall_exceeded":
            self.warn(
                f"Stopped after {_seconds(self.caps.wall_s)} s (the time limit for one check)"
            )
        elif code != "cancelled":
            self.warn(f"Live DNS lookups were stopped after {self.sent} lookups")

    def cap_domain(self, dom: _Domain) -> None:
        if dom.capped:
            return
        dom.capped = True
        self.res.capped = True
        self.warn(f"Stopped looking up {dom.name} after {self.caps.max_queries_per_domain} lookups")

    def blocked(self, dom: _Domain) -> str | None:
        if self.res.stopped is not None:
            return self.res.stopped
        return "domain_cap" if dom.capped else None

    def refuse(self, name: str, exc: NameRefused) -> str:
        """Record a name that is never looked up; returns the note of its observation."""
        self.res.refused.append(name)
        text = "is a private name" if exc.code == "reserved_name" else REFUSAL_TEXT[exc.code]
        if self.private_shown < MAX_PRIVATE_WARNINGS:
            self.private_shown += 1
            self.warn(f"Not looked up: {exc.name} {text}")
        else:
            self.private_more += 1
        return PRIVATE_NOTE if exc.code == "reserved_name" else text.removeprefix("is ")

    def add(self, rec: RecordObs) -> RecordObs:
        self.res.records.append(rec)
        return rec

    # -- packets --

    def log(
        self,
        resolver: Resolver,
        transport: str,
        qname: str,
        qtype: str,
        pkt: _Packet,
        ms: int,
        rcode: str | None,
    ) -> None:
        level = "info" if pkt.outcome in _INFO_OUTCOMES else "warn"
        self.pending.append(
            partial(
                netpolicy.log_egress,
                self.events,
                "email",
                resolver.ip,
                resolver.port,
                transport,
                outcome=pkt.outcome,
                purpose=PHASE,
                ms=ms,
                detail=f"{qtype} {qname}: {pkt.note}",
                level=level,
            )
        )
        self.res.queries.append(
            QueryLog(qname, qtype, transport, resolver.label, rcode, pkt.answers, ms, pkt.outcome)
        )
        pkt.query = {"rcode": rcode, "ms": ms, "resolver": resolver.label}

    async def packet(
        self,
        dom: _Domain,
        qname: str,
        rdtype: int,
        resolver: Resolver,
        transport: str,
        timeout: float,
    ) -> _Packet:
        """One packet (or a denial); its egress row and warnings are flushed before it returns."""
        try:
            return await self._packet(dom, qname, rdtype, resolver, transport, timeout)
        finally:
            await self.flush()

    async def _packet(
        self,
        dom: _Domain,
        qname: str,
        rdtype: int,
        resolver: Resolver,
        transport: str,
        timeout: float,
    ) -> _Packet:
        blocked = self.blocked(dom)
        if blocked is not None:
            self.res.denied += 1
            return _Packet(denied=blocked)
        if self.refresh is not None:
            await self.refresh()  # the opt-in is read off the loop; check() sees the cache
        try:
            self.session.check()
            if dom.packets >= self.caps.max_queries_per_domain:
                self.cap_domain(dom)
                self.res.denied += 1
                return _Packet(denied="domain_cap")
            self.session.count("queries")
        except netpolicy.EgressDenied as exc:
            self.stop(exc.code)
            self.res.denied += 1
            return _Packet(denied=exc.code)
        dom.packets += 1
        qtype = dns.rdatatype.to_text(rdtype)
        async with self.session.slot():
            q = dns.message.make_query(
                dns.name.from_text(qname, origin=dns.name.root),
                rdtype,
                use_edns=0,
                payload=self.caps.edns_payload,
                want_dnssec=False,
            )
            send = _udp if transport == "udp" else _tcp
            task = asyncio.ensure_future(send(q, resolver, timeout))
            closer = _TaskCloser(task)
            try:
                self.session.track(closer)
            except netpolicy.EgressDenied as exc:
                task.cancel()  # before its first step: nothing is sent
                await asyncio.wait({task})
                self.stop(exc.code)
                self.res.denied += 1
                return _Packet(denied=exc.code)
            self.sent += 1
            self.pairs.add((qname, qtype))
            started = time.monotonic()
            expired = False
            try:
                await asyncio.wait({task}, timeout=timeout + _GRACE_S)
            finally:
                self.session.untrack(closer)
                if not task.done():
                    expired = True
                    task.cancel()
                    await asyncio.wait({task})
            ms = round((time.monotonic() - started) * 1000)
        rcode: str | None = None
        if expired:
            pkt = _Packet(outcome="timeout", note=TIMED_OUT)
        elif task.cancelled():  # the session closed it: cancel, kill switch or wall clock
            reason = self.session.reason or "cancelled"
            pkt = _Packet(outcome="closed_by_policy", note="stopped", closed=reason)
        elif (exc := task.exception()) is not None:
            pkt = _failure(exc)
        else:
            reply = task.result()
            rcode = dns.rcode.to_text(reply.rcode())
            pkt = _classify(reply, qname, rdtype, transport)
        self.log(resolver, transport, qname, qtype, pkt, ms, rcode)
        if pkt.closed is not None:
            self.stop(pkt.closed)
        return pkt

    # -- one name --

    def _done(self, pkt: _Packet) -> _Answer:
        if pkt.closed is not None:
            note = TIMED_OUT if pkt.closed == "wall_exceeded" else _CLOSED_NOTE
            return _Answer("lookup_failed", note=note, query=pkt.query, sent=True)
        if pkt.outcome == "ok":
            notes = [f"via CNAME to {pkt.owner}"] if pkt.owner else []
            if pkt.cut:
                notes.append(CUT_NOTE)
            note = "; ".join(notes) or None
            return _Answer("found", pkt.values, note=note, query=pkt.query, sent=True)
        if pkt.outcome in ("nxdomain", "nodata"):
            return _Answer("missing", query=pkt.query, sent=True)
        return _Answer("lookup_failed", note=pkt.note, query=pkt.query, sent=True)

    async def ask(self, dom: _Domain, qname: str, rdtype: int) -> _Answer:
        """One name/type: UDP attempts (the second to the next resolver), TCP after a TC."""
        key = (qname, rdtype)
        cached = self.cache.get(key)
        if cached is not None:
            return cached
        decision = netpolicy.check_target("email", qname)
        if not decision.allowed:
            code = decision.reason_code
            exc = NameRefused(
                code if code in ("reserved_name", "ip_literal") else "invalid_name", qname
            )
            answer = _Answer("refused", note=self.refuse(qname, exc))
            self.cache[key] = answer
            await self.flush()
            return answer
        answer = await self._attempts(dom, qname, rdtype)
        if answer.state != "not_sent":
            self.cache[key] = answer
        return answer

    async def _attempts(self, dom: _Domain, qname: str, rdtype: int) -> _Answer:
        caps = self.caps
        deadline = time.monotonic() + caps.name_lifetime_s
        failure: _Packet | None = None
        for attempt in range(max(caps.attempts, 1)):
            left = deadline - time.monotonic()
            if left <= 0:
                break
            resolver = self.resolvers[attempt % len(self.resolvers)]
            timeout = min(caps.query_timeout_s, left)
            pkt = await self.packet(dom, qname, rdtype, resolver, "udp", timeout)
            if pkt.denied is not None:
                if failure is not None:
                    return self._done(failure)
                return _Answer("not_sent", note=_NOT_SENT.get(pkt.denied, _STOPPED_NOTE))
            if pkt.outcome == "truncated":
                left = deadline - time.monotonic()
                if left <= 0:
                    return _Answer("lookup_failed", note=TIMED_OUT, query=pkt.query, sent=True)
                tcp = await self.packet(
                    dom, qname, rdtype, resolver, "tcp", min(caps.tcp_timeout_s, left)
                )
                if tcp.denied is not None:
                    note = _NOT_SENT.get(tcp.denied, _STOPPED_NOTE)
                    return _Answer("lookup_failed", note=note, query=pkt.query, sent=True)
                return self._done(tcp)
            if pkt.outcome in _RETRY_OUTCOMES and pkt.closed is None:
                failure = pkt  # a cancel meanwhile denies the retry; the step then raises
                continue
            return self._done(pkt)
        if failure is not None:
            return self._done(failure)
        return _Answer("lookup_failed", note=TIMED_OUT)

    @staticmethod
    def obs(
        rtype: RecordType,
        name: str,
        answer: _Answer,
        keep: Keep | None = None,
        selector: str | None = None,
    ) -> RecordObs:
        if answer.state == "found":
            values = tuple(v for v in answer.values if keep(v)) if keep else answer.values
            if not values:
                return RecordObs(
                    rtype, name, "missing", "live", selector=selector, query=answer.query
                )
            return RecordObs(
                rtype, name, "found", "live", values, selector, answer.note, answer.query
            )
        state = "lookup_failed" if answer.state == "not_sent" else answer.state
        return RecordObs(
            rtype,
            name,
            state,
            "live",
            selector=selector,
            note=answer.note,
            query=answer.query,
        )

    # -- the plan of one domain --

    async def domain(self, name: str) -> None:
        dom = _Domain(name)
        txt, mx = dns.rdatatype.TXT, dns.rdatatype.MX
        dmarc_name = owner_name(name, "dmarc")
        apex, dmarc, mx_answer = await asyncio.gather(
            self.ask(dom, name, txt), self.ask(dom, dmarc_name, txt), self.ask(dom, name, mx)
        )
        apex_obs = self.add(self.obs("spf", name, apex, is_spf))
        dmarc_obs = self.add(self.obs("dmarc", dmarc_name, dmarc, looks_like_dmarc))
        self.add(self.obs("mx", name, mx_answer))
        await self.step_done()

        await self.spf_targets(dom, apex_obs)
        await self.step_done()

        await self.dkim(dom)
        await self.step_done()

        org = registrable(name)
        if dmarc_obs.state == "missing" and org != name:
            org_name = owner_name(org, "dmarc")
            answer = await self.ask(dom, org_name, txt)
            if answer.state != "not_sent":
                self.add(self.obs("dmarc", org_name, answer, looks_like_dmarc))
        await self.step_done()

        fixed: list[tuple[RecordType, str, Keep]] = [
            ("mta_sts", owner_name(name, "mta_sts"), _tagged(_STS_VERSION)),
            ("tls_rpt", owner_name(name, "tls_rpt"), _tagged(_TLSRPT_VERSION)),
            ("bimi", owner_name(name, "bimi"), _tagged(_BIMI_VERSION)),
        ]
        answers = await asyncio.gather(*(self.ask(dom, qname, txt) for _, qname, _ in fixed))
        for (rtype, qname, keep), answer in zip(fixed, answers, strict=True):
            self.add(self.obs(rtype, qname, answer, keep))
        await self.step_done()

        await self.rua_auth(dom, dmarc_obs)
        await self.step_done()

    @staticmethod
    def _single_spf(rec: RecordObs) -> SpfRecord | None:
        if rec.state != "found":
            return None
        values = [v for v in rec.values if is_spf(v)]
        return parse_spf(values[0]) if len(values) == 1 else None

    def _expand(
        self, record: SpfRecord, depth: int, count: int, seen: set[str], out: list[str]
    ) -> int:
        """Queue `record`'s include/redirect targets; returns the running lookup count."""
        targets = include_targets(record)
        count += max(record.lookup_terms - len(targets), 0)
        for raw in targets:
            count += 1
            try:
                target = normalise_target(raw)
            except NameRefused as exc:
                if raw not in seen:
                    seen.add(raw)
                    self.add(RecordObs("spf", raw, "refused", "live", note=self.refuse(raw, exc)))
                continue
            if target in seen:
                continue
            seen.add(target)
            if depth > self.caps.spf_max_depth or count > self.caps.spf_max_lookups:
                self.add(RecordObs("spf", target, "lookup_failed", "live", note=LIMIT_NOTE))
                continue
            out.append(target)
        return count

    async def spf_targets(self, dom: _Domain, apex: RecordObs) -> None:
        """Breadth-first by depth; each target once; private names never leave the process."""
        record = self._single_spf(apex)
        if record is None:
            return
        seen = {dom.name}
        level: list[str] = []
        count = self._expand(record, 1, 0, seen, level)
        depth = 1
        while level:
            answers = await asyncio.gather(*(self.ask(dom, t, dns.rdatatype.TXT) for t in level))
            self.check_cancel()
            following: list[str] = []
            for target, answer in zip(level, answers, strict=True):
                rec = self.add(self.obs("spf", target, answer))
                nested = self._single_spf(rec)
                if nested is not None:
                    count = self._expand(nested, depth + 1, count, seen, following)
            level = following
            depth += 1

    async def dkim(self, dom: _Domain) -> None:
        """The wildcard probe, then selectors in batches until 2 usable keys or the cap."""
        name = dom.name
        requested = self.selectors.get(name, ())
        header = self.header_selectors.get(name, ())
        fixed = set(selector_order(requested, header, (), guess=False))
        probe = await self.ask(dom, f"{random_label()}._domainkey.{name}", dns.rdatatype.TXT)
        self.check_cancel()
        wildcard = probe.state == "found"
        guess = probe.state == "missing"  # a failed probe proves nothing: no guessing either
        self.res.wildcard[name] = wildcard
        order = selector_order(requested, header, self.providers if guess else (), guess=guess)
        pending = [s for s in order if valid_selector(s)][: self.caps.max_selectors]
        tried = 0
        good = 0
        while pending:
            batch, pending = (
                pending[: self.caps.max_concurrency],
                pending[self.caps.max_concurrency :],
            )
            names = [owner_name(name, "dkim", selector=s) for s in batch]
            if self.blocked(dom) is not None:
                answers = [
                    _Answer("not_sent", note=_NOT_SENT.get(self.blocked(dom) or "", _STOPPED_NOTE))
                    for _ in batch
                ]
            else:
                answers = list(
                    await asyncio.gather(*(self.ask(dom, n, dns.rdatatype.TXT) for n in names))
                )
                self.check_cancel()
            for selector, qname, answer in zip(batch, names, answers, strict=True):
                if answer.sent:
                    tried += 1
                if answer.state == "not_sent" and selector not in fixed:
                    continue  # a guessed selector that was never asked is not a record
                rec = self.add(self.obs("dkim", qname, answer, _is_dkim, selector))
                if rec.state == "found" and any(usable(parse_dkim(v)) for v in rec.values):
                    good += 1
            if good >= USABLE_KEYS_ENOUGH:
                pending = [s for s in pending if s in fixed]  # asked-for selectors still run
        self.res.selectors_tried[name] = tried

    async def rua_auth(self, dom: _Domain, dmarc: RecordObs) -> None:
        """External report destinations that must authorise the reports (RFC 7489 §7.1)."""
        values = [v for v in dmarc.values if looks_like_dmarc(v)] if dmarc.state == "found" else []
        if not values:
            return
        org = registrable(dom.name)
        targets = [t for t in rua_domains(parse_dmarc(values[0])) if not is_under(t, org)]
        asks: list[tuple[str, str]] = []
        for raw in targets[: self.caps.max_rua_auth]:
            try:
                target = normalise_target(raw)
            except NameRefused as exc:
                qname = f"{dom.name}._report._dmarc.{raw}"
                self.add(RecordObs("dmarc", qname, "refused", "live", note=self.refuse(raw, exc)))
                continue
            asks.append((target, owner_name(dom.name, "report", rua_domain=target)))
        answers = await asyncio.gather(*(self.ask(dom, q, dns.rdatatype.TXT) for _, q in asks))
        for (_, qname), answer in zip(asks, answers, strict=True):
            if answer.state != "not_sent":
                self.add(self.obs("dmarc", qname, answer, looks_like_dmarc))

    async def finish(self, wall_s: float) -> None:
        if self.private_more:
            self.warn(f"…and {self.private_more} more private names were not looked up")
        count = len(self.pairs)
        names = "1 DNS name" if count == 1 else f"{count} DNS names"
        labels = ", ".join(r.label for r in self.resolvers)
        self.pending.append(
            partial(self.events.log, PHASE, f"Looked up {names} via {labels} in {wall_s:.1f} s")
        )
        await self.flush()


def _drain(calls: Sequence[Callable[[], object]]) -> None:
    for call in calls:
        call()


async def run_live(
    domains: Sequence[str],
    *,
    resolvers: Sequence[Resolver],
    events: ScanEvents,
    scan_id: str,
    cancel: CancelToken,
    opt_in: Callable[[], bool],
    selectors: Mapping[str, Sequence[str]],
    header_selectors: Mapping[str, Sequence[str]],
    providers: Sequence[str],
    progress: Callable[[int, int], None] | None = None,
) -> LiveResult:
    """Look up every domain's records, one domain after another (spec §6.3).

    Raises `ScanCancelled` when `cancel` is set; every other stop (scan or domain budget, opt-in
    off, wall clock, kill switch) ends with the remaining fixed names `lookup_failed`.
    """
    if not resolvers:
        raise ValueError("run_live needs at least one resolver")
    if cancel.is_set():
        raise ScanCancelled()
    caps = netpolicy.EMAIL_CAPS
    started = time.monotonic()
    async with netpolicy.egress_session(
        "email",
        scan_id,
        cancel=cancel,
        limits={"queries": caps.max_queries_per_scan},
        concurrency=caps.max_concurrency,
        wall_s=caps.wall_s,
        opt_in=opt_in,
    ) as session:
        run = _Run(
            caps=caps,
            session=session,
            events=events,
            resolvers=resolvers,
            cancel=cancel,
            selectors=selectors,
            header_selectors=header_selectors,
            providers=providers,
            progress=progress,
            total_steps=len(domains) * STEPS_PER_DOMAIN,
            refresh=opt_in.refresh if isinstance(opt_in, OptIn) else None,
        )
        try:
            for name in domains:
                await run.domain(name)
        finally:
            await run.flush()  # a cancel still leaves one egress row per packet sent
    run.res.wall_s = round(time.monotonic() - started, 2)
    await run.finish(run.res.wall_s)
    return run.res
