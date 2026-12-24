"""The network module's only socket opener: connections and lookups over one egress session.

Every connection goes through `NetTransport.connect`, which checks the session, refuses any
`(ip, port)` outside the scan's plan, counts it against the caps, waits for a concurrency slot
and the pacing interval, dials through the `OPEN_CONNECTION` seam and tracks the connect and
the stream in the session, so cancel, `kill_all` or the wall clock closes them at once. Each
connection and each lookup becomes one egress row in the `EgressLedger`, which hands rows to
its sink in batches every `FLUSH_S` seconds (R72).

Seams (module attributes, looked up at call time): `RESOLVER`, `OPEN_CONNECTION`, `FLUSH_S`.
The shared test guard wraps `OPEN_CONNECTION` (R100), so it is only ever called as
`OPEN_CONNECTION(ip, port, ...)` from this module.
"""

from __future__ import annotations

import asyncio
import logging
import socket
import ssl
import time
from collections.abc import AsyncIterator, Callable, Iterable, Sequence
from contextlib import AbstractAsyncContextManager, asynccontextmanager, suppress
from dataclasses import asdict, dataclass
from types import TracebackType

from app import netpolicy
from app.jobs.cancel import CancelToken
from app.jobs.events import EgressRow
from app.netpolicy import NETWORK_CAPS, EgressDenied, EgressSession, NetworkCaps, Scope

_log = logging.getLogger(__name__)

TLS_HANDSHAKE_TIMEOUT_S = 5.0
CLOSE_TIMEOUT_S = 1.0  # a TLS close waits for the peer's close_notify; abort after this

Sink = Callable[[Sequence[EgressRow]], int]


def _system_resolve(host: str) -> list[str]:
    """The system resolver: unique addresses in the order getaddrinfo returned them."""
    infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    return list(dict.fromkeys(str(info[4][0]) for info in infos))


RESOLVER: Callable[[str], list[str]] = _system_resolve
OPEN_CONNECTION = asyncio.open_connection
FLUSH_S = 0.5


class TargetUnresolved(Exception):
    """A name gave no address (not found, no answer in time, or an empty answer)."""


@dataclass
class EgressTotals:
    rows: int = 0
    connections: int = 0
    handshakes: int = 0
    http_requests: int = 0
    dns_lookups: int = 0
    bytes_out: int = 0
    bytes_in: int = 0
    denied: int = 0

    def as_dict(self) -> dict[str, int]:
        return asdict(self)


class EgressLedger:
    """Every egress row of one session: kept in `records`, handed to `sink` in batches.

    Used as an async context manager it flushes every `FLUSH_S` seconds and once more on exit.
    A batch the sink fails to write is kept and retried with the next flush.
    """

    def __init__(self, sink: Sink | None, *, phase: str = "queued") -> None:
        self.phase = phase
        self.totals = EgressTotals()
        self.records: list[EgressRow] = []
        self._sink = sink
        self._buffer: list[EgressRow] = []
        self._flush_lock = asyncio.Lock()
        self._stop = asyncio.Event()
        self._task: asyncio.Task[None] | None = None

    def add(
        self,
        host: str,
        port: int | None,
        proto: str,
        *,
        outcome: str,
        ms: int | None = None,
        detail: str = "",
        level: str | None = None,
    ) -> None:
        row = netpolicy.egress_row(
            host, port, proto, outcome=outcome, phase=self.phase, ms=ms, detail=detail, level=level
        )
        self.records.append(row)
        if self._sink is not None:
            self._buffer.append(row)
        self.totals.rows += 1
        if outcome == "denied":
            self.totals.denied += 1

    async def flush(self) -> None:
        async with self._flush_lock:
            if self._sink is None or not self._buffer:
                return
            batch, self._buffer = self._buffer, []
            try:
                await asyncio.to_thread(self._sink, batch)
            except BaseException:
                self._buffer[:0] = batch  # keep the order; the next flush retries
                raise

    async def _flush_every_interval(self) -> None:
        while not self._stop.is_set():
            with suppress(TimeoutError):
                await asyncio.wait_for(self._stop.wait(), FLUSH_S)
            if self._stop.is_set():
                return
            try:
                await self.flush()
            except Exception as exc:
                _log.warning("Writing %d egress rows failed: %s", len(self._buffer), exc)

    async def __aenter__(self) -> EgressLedger:
        self._task = asyncio.create_task(self._flush_every_interval())
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self._stop.set()
        if self._task is not None:
            await self._task  # finishes a batch in flight, so batches stay in order
            self._task = None
        await self.flush()


class _LoopCloser:
    """Closes a stream from any thread (`kill_all` may run in a worker thread).

    A TLS stream is aborted: its close would wait for the peer's close_notify.
    """

    def __init__(self, writer: asyncio.StreamWriter, loop: asyncio.AbstractEventLoop) -> None:
        self._writer = writer
        self._loop = loop
        self._tls = writer.get_extra_info("ssl_object") is not None

    def _shut(self) -> None:
        if self._tls:
            self._writer.transport.abort()
        else:
            self._writer.close()

    def close(self) -> None:
        try:
            on_loop = asyncio.get_running_loop() is self._loop
        except RuntimeError:  # no loop in this thread: a worker thread
            on_loop = False
        if on_loop:
            self._shut()
            return
        with suppress(RuntimeError):  # the loop is already closed
            self._loop.call_soon_threadsafe(self._shut)


class _TaskCloser:
    """Cancels a connect in progress from any thread."""

    def __init__(self, task: asyncio.Task, loop: asyncio.AbstractEventLoop) -> None:
        self._task = task
        self._loop = loop

    def close(self) -> None:
        with suppress(RuntimeError):
            self._loop.call_soon_threadsafe(self._task.cancel)


class Stream:
    """One open connection; byte counts feed the ledger totals; `connect_ms` is the dial time."""

    def __init__(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        *,
        ip: str,
        port: int,
        tls: bool,
        totals: EgressTotals,
        connect_ms: int = 0,
    ) -> None:
        self.ip = ip
        self.port = port
        self.tls = tls
        self.connect_ms = connect_ms  # the dial alone: no slot or pacing wait
        self.bytes_in = 0
        self.bytes_out = 0
        self._reader = reader
        self._writer = writer
        self._totals = totals

    def _got(self, data: bytes) -> bytes:
        self.bytes_in += len(data)
        self._totals.bytes_in += len(data)
        return data

    async def read(self, n: int, *, timeout: float) -> bytes:
        """Up to `n` bytes; `b""` at EOF; TimeoutError when nothing came in time."""
        return self._got(await asyncio.wait_for(self._reader.read(n), timeout))

    async def read_upto(self, cap: int, *, timeout: float) -> bytes:
        """Read until `cap` bytes, EOF or `timeout` seconds; never raises on timeout."""
        loop = asyncio.get_running_loop()
        deadline = loop.time() + timeout
        chunks: list[bytes] = []
        got = 0
        while got < cap:
            left = deadline - loop.time()
            if left <= 0:
                break
            try:
                data = await asyncio.wait_for(self._reader.read(cap - got), left)
            except TimeoutError:
                break
            if not data:
                break
            chunks.append(self._got(data))
            got += len(data)
        return b"".join(chunks)

    async def write(self, data: bytes) -> None:
        self._writer.write(data)
        await self._writer.drain()
        self.bytes_out += len(data)
        self._totals.bytes_out += len(data)

    @property
    def ssl_object(self) -> ssl.SSLObject | None:
        return self._writer.get_extra_info("ssl_object")

    @property
    def peer_der(self) -> bytes | None:
        obj = self.ssl_object
        return obj.getpeercert(binary_form=True) if obj is not None else None


def _connect_outcome(exc: BaseException, *, tls: bool) -> str:
    if isinstance(exc, ssl.SSLError | ssl.CertificateError):
        return "tls_error"
    if isinstance(exc, ConnectionRefusedError):
        return "refused"
    if isinstance(exc, TimeoutError):
        return "timeout"
    if tls and isinstance(exc, ConnectionError):
        return "tls_error"  # the peer hung up during the handshake
    return "unreachable"


def _ssl_detail(exc: BaseException) -> str:
    reason = getattr(exc, "reason", None)
    return reason if isinstance(reason, str) else ""


async def _close_writer(writer: asyncio.StreamWriter) -> None:
    writer.close()
    try:
        await asyncio.wait_for(writer.wait_closed(), CLOSE_TIMEOUT_S)
    except TimeoutError:
        writer.transport.abort()
    except Exception:
        pass  # a reset or a TLS error while closing: the socket is gone either way


class NetTransport:
    """The scan's connections and lookups; built by `open_transport`."""

    def __init__(
        self,
        session: EgressSession,
        ledger: EgressLedger,
        *,
        caps: NetworkCaps,
        scope: Scope,
        ports: Iterable[tuple[str, int]],
    ) -> None:
        self.session = session
        self.ledger = ledger
        self.caps = caps
        self.scope = scope
        self._allowed = frozenset(ports)
        self._http_slots: dict[str, asyncio.Semaphore] = {}

    def check(self) -> None:
        self.session.check()

    def remaining(self, what: str) -> int:
        return self.session.remaining(what)

    def http_slot(self, ip: str) -> AbstractAsyncContextManager[None]:
        slot = self._http_slots.get(ip)
        if slot is None:
            slot = self._http_slots[ip] = asyncio.Semaphore(self.caps.max_http_in_flight)
        return slot

    def _denied(self) -> EgressDenied:
        reason = self.session.reason or "not_allowed"
        return EgressDenied(reason, f"stopped: {reason}")

    @asynccontextmanager
    async def connect(
        self,
        ip: str,
        port: int,
        *,
        purpose: str,
        proto: str = "tcp",
        ssl_ctx: ssl.SSLContext | None = None,
        server_hostname: str | None = None,
        timeout: float | None = None,
        count_tls: bool = False,
        log: bool = True,
    ) -> AsyncIterator[Stream]:
        """One connection to a planned `(ip, port)`; its egress row is written on close."""
        self.check()
        totals = self.ledger.totals
        if (ip, port) not in self._allowed:
            totals.connections += 1  # keeps rows == connections + dns_lookups
            self.ledger.add(ip, port, proto, outcome="denied", detail="not in this scan's plan")
            raise EgressDenied("not_allowed", f"{ip}:{port} is not in this scan's plan")
        self.session.count("connections")
        if count_tls:
            self.session.count("tls")
        async with self.session.slot():
            await self.session.pace()
            self.check()
            reader, writer, ms = await self._dial(
                ip,
                port,
                proto=proto,
                ssl_ctx=ssl_ctx,
                server_hostname=server_hostname,
                timeout=timeout if timeout is not None else self.caps.connect_timeout_s,
                count_tls=count_tls,
            )
            closer = _LoopCloser(writer, asyncio.get_running_loop())
            try:
                self.session.track(closer)
            except EgressDenied:
                await _close_writer(writer)
                self.ledger.add(ip, port, proto, outcome="closed_by_policy", ms=ms)
                raise
            _log.debug("%s connection to %s:%d open after %d ms", purpose, ip, port, ms)
            try:
                yield Stream(
                    reader,
                    writer,
                    ip=ip,
                    port=port,
                    tls=ssl_ctx is not None,
                    totals=totals,
                    connect_ms=ms,
                )
            finally:
                self.session.untrack(closer)
                try:
                    await _close_writer(writer)
                finally:
                    if log:
                        self.ledger.add(ip, port, proto, outcome="open", ms=ms)

    async def _dial(
        self,
        ip: str,
        port: int,
        *,
        proto: str,
        ssl_ctx: ssl.SSLContext | None,
        server_hostname: str | None,
        timeout: float,
        count_tls: bool,
    ) -> tuple[asyncio.StreamReader, asyncio.StreamWriter, int]:
        totals = self.ledger.totals
        totals.connections += 1
        if count_tls:
            totals.handshakes += 1
        loop = asyncio.get_running_loop()

        async def open_one() -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
            opening = OPEN_CONNECTION(
                ip,
                port,
                ssl=ssl_ctx,
                server_hostname=server_hostname if ssl_ctx is not None else None,
                ssl_handshake_timeout=TLS_HANDSHAKE_TIMEOUT_S if ssl_ctx is not None else None,
            )
            return await asyncio.wait_for(opening, timeout)

        started = time.monotonic()

        def elapsed() -> int:
            return round((time.monotonic() - started) * 1000)

        task = loop.create_task(open_one())
        closer = _TaskCloser(task, loop)
        try:
            self.session.track(closer)
        except EgressDenied:
            await asyncio.gather(task, return_exceptions=True)
            self.ledger.add(ip, port, proto, outcome="closed_by_policy", ms=elapsed())
            raise
        try:
            reader, writer = await task
        except asyncio.CancelledError:
            current = asyncio.current_task()
            if current is not None and current.cancelling():
                self.ledger.add(ip, port, proto, outcome="cancelled", ms=elapsed())
                raise  # this coroutine itself is being cancelled
            self.ledger.add(ip, port, proto, outcome="closed_by_policy", ms=elapsed())
            raise self._denied() from None
        except OSError as exc:  # ssl.SSLError and TimeoutError included
            outcome = _connect_outcome(exc, tls=ssl_ctx is not None)
            detail = _ssl_detail(exc) if outcome == "tls_error" else ""
            self.ledger.add(ip, port, proto, outcome=outcome, ms=elapsed(), detail=detail)
            raise
        finally:
            self.session.untrack(closer)
        return reader, writer, elapsed()

    async def resolve(self, host: str, *, timeout: float = 5.0) -> list[str]:
        """The addresses of `host` via `RESOLVER`; one egress row; TargetUnresolved when none."""
        self.check()
        self.ledger.totals.dns_lookups += 1
        started = time.monotonic()
        detail = ""
        addresses: list[str] = []
        try:
            addresses = await asyncio.wait_for(asyncio.to_thread(RESOLVER, host), timeout)
        except TimeoutError:
            detail = "no answer in time"
        except (OSError, UnicodeError):  # socket.gaierror included
            detail = "not found"
        ms = round((time.monotonic() - started) * 1000)
        if not addresses:
            self.ledger.add(
                host, None, "resolve", outcome="error", ms=ms, detail=detail or "no address"
            )
            raise TargetUnresolved(host)
        self.ledger.add(host, None, "resolve", outcome="ok", ms=ms, detail=", ".join(addresses))
        return addresses


@asynccontextmanager
async def open_transport(
    scan_id: str,
    *,
    scope: Scope,
    ports: Iterable[tuple[str, int]],
    cancel: CancelToken,
    sink: Sink | None = None,
    caps: NetworkCaps | None = None,
    phase: str = "queued",
) -> AsyncIterator[NetTransport]:
    """One egress session and its ledger; `ports` are the plan's `(ip, real_port)` pairs."""
    c = caps or NETWORK_CAPS[scope]
    async with (
        EgressLedger(sink, phase=phase) as ledger,
        netpolicy.egress_session(
            "network",
            scan_id,
            cancel=cancel,
            limits={"connections": c.max_connections, "http": c.max_http, "tls": c.max_tls},
            concurrency=c.concurrency,
            wall_s=c.wall_s,
            min_interval_s=c.min_interval_s,
        ) as session,
    ):
        yield NetTransport(session, ledger, caps=c, scope=scope, ports=ports)
