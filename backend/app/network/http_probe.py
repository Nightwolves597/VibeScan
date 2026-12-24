"""A minimal, read-only HTTP/1.1 client on the scan's transport, parsed by `h11` (spec §6.5).

One request per connection: `GET` or `HEAD`, exactly four headers (`Host`, `User-Agent`,
`Accept: */*`, `Connection: close`), no cookie, no `Authorization`, no `Accept-Encoding`, no
query string and no body. Redirects are never followed. The response head is read up to
`HEADER_BYTES` within `HEADER_TIMEOUT_S`, the body up to `BODY_BYTES` within `BODY_TIMEOUT_S`;
the rest is never read and the socket is closed with it unread. `https` uses a context that
verifies nothing (the TLS phase judges certificates) and sends the typed host as SNI.

Each request counts once against the session's `http` cap and `totals.http_requests`, waits for
the target's `http_slot`, and leaves exactly one egress row,
`http <ip>:<port> → <status> (<ms> ms) · <method> <path>` (a failure after the connect:
outcome `error`, detail the reason; a failed connect keeps the transport's own row), so
`totals.rows == totals.connections` still holds. Failures raise `HttpError`; `EgressDenied`
(cap, wall clock, cancel, kill) propagates untouched.
"""

from __future__ import annotations

import ipaddress
import ssl
import time
import warnings
from dataclasses import dataclass
from importlib import metadata
from typing import Literal

import h11

from app.netpolicy import EgressDenied
from app.network import transport
from app.network.transport import NetTransport, Stream

HEADER_BYTES = 16384
BODY_BYTES = 65536
HEADER_TIMEOUT_S = 5.0
BODY_TIMEOUT_S = 5.0
_READ_CHUNK = 4096
_FRAMING_ALLOWANCE = HEADER_BYTES  # chunked framing read on top of the body cap, at most

Scheme = Literal["http", "https"]
Method = Literal["GET", "HEAD"]
Reason = Literal["connect", "timeout", "too_large", "protocol"]


def _version() -> str:
    try:
        return metadata.version("vibescan-backend")
    except metadata.PackageNotFoundError:
        return "dev"


USER_AGENT = f"VibeScan/{_version()} (owner-attested read-only check)"


class HttpError(Exception):
    """A request that gave no usable response; `reason` is connect|timeout|too_large|protocol."""

    def __init__(self, reason: Reason, message: str = "") -> None:
        super().__init__(message or reason)
        self.reason: Reason = reason


@dataclass(frozen=True)
class HttpResponse:
    status: int
    reason: str
    headers: tuple[tuple[str, str], ...]  # lower-cased names, latin-1 values, in order
    body: bytes
    truncated: bool  # the body was longer than what was read (or was not read at all)
    ms: int

    def header(self, name: str) -> str | None:
        """The value of `name` (any case); repeated headers joined with ", "; None if absent."""
        key = name.lower()
        values = [value for header, value in self.headers if header == key]
        return ", ".join(values) if values else None


def _is_ip(text: str) -> bool:
    try:
        ipaddress.ip_address(text.strip("[]"))
    except ValueError:
        return False
    return True


def host_header(host: str | None, ip: str, port: int, scheme: str) -> str:
    """The typed host, else the IP (IPv6 in brackets), plus `:port` unless it is the default."""
    name = host or (f"[{ip}]" if ":" in ip else ip)
    default = (scheme == "http" and port == 80) or (scheme == "https" and port == 443)
    return name if default else f"{name}:{port}"


def tls_context() -> ssl.SSLContext:
    """No verification and security level 0, so weak servers still answer; TLS 1.2 at least."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
    return ctx


def _request_bytes(method: Method, path: str, host: str) -> tuple[h11.Connection, bytes]:
    conn = h11.Connection(our_role=h11.CLIENT, max_incomplete_event_size=HEADER_BYTES)
    headers = [
        ("Host", host),
        ("User-Agent", USER_AGENT),
        ("Accept", "*/*"),
        ("Connection", "close"),
    ]
    data = conn.send(h11.Request(method=method, target=path, headers=headers))
    data += conn.send(h11.EndOfMessage()) or b""
    return conn, data or b""


def _deadline_left(deadline: float) -> float:
    return deadline - time.monotonic()


async def _read_head(stream: Stream, conn: h11.Connection) -> h11.Response:
    """Feed `conn` until the final response head; never more than `HEADER_BYTES` read."""
    deadline = time.monotonic() + HEADER_TIMEOUT_S
    got = 0
    while True:
        try:
            event = conn.next_event()
        except h11.RemoteProtocolError as exc:
            raise HttpError("protocol", str(exc)) from None
        if isinstance(event, h11.Response):
            return event
        if isinstance(event, h11.InformationalResponse):
            continue  # 100 Continue and friends: the final head follows
        if event is not h11.NEED_DATA:
            raise HttpError("protocol", f"unexpected {type(event).__name__}")
        if got >= HEADER_BYTES:
            raise HttpError("too_large", f"no response head in {HEADER_BYTES} bytes")
        left = _deadline_left(deadline)
        if left <= 0:
            raise HttpError("timeout", "no response head in time")
        try:
            data = await stream.read(min(_READ_CHUNK, HEADER_BYTES - got), timeout=left)
        except TimeoutError:
            raise HttpError("timeout", "no response head in time") from None
        except OSError as exc:
            raise HttpError("connect", str(exc)) from None
        if not data:
            raise HttpError("protocol", "connection closed before a response")
        got += len(data)
        conn.receive_data(data)


async def _read_body(stream: Stream, conn: h11.Connection) -> tuple[bytes, bool]:
    """Body bytes up to `BODY_BYTES` within `BODY_TIMEOUT_S`; True when more was left unread."""
    deadline = time.monotonic() + BODY_TIMEOUT_S
    body = bytearray()
    raw = 0
    while True:
        try:
            event = conn.next_event()
        except h11.RemoteProtocolError:
            return bytes(body), True  # broken framing: keep what was read
        if isinstance(event, h11.Data):
            room = BODY_BYTES - len(body)
            body += event.data[:room]
            if len(event.data) > room:
                return bytes(body), True
            continue
        if isinstance(event, h11.EndOfMessage | h11.ConnectionClosed):
            return bytes(body), False
        if event is not h11.NEED_DATA:
            return bytes(body), True
        if len(body) >= BODY_BYTES or raw >= BODY_BYTES + _FRAMING_ALLOWANCE:
            return bytes(body), True
        left = _deadline_left(deadline)
        if left <= 0:
            return bytes(body), True
        want = max(1, min(BODY_BYTES - len(body), BODY_BYTES + _FRAMING_ALLOWANCE - raw))
        try:
            data = await stream.read(want, timeout=left)
        except (TimeoutError, OSError):
            return bytes(body), True
        raw += len(data)
        try:
            conn.receive_data(data)  # b"" marks the end of the stream
        except RuntimeError:
            return bytes(body), True


def _decode_headers(event: h11.Response) -> tuple[tuple[str, str], ...]:
    return tuple(
        (bytes(name).decode("latin-1").lower(), bytes(value).decode("latin-1"))
        for name, value in event.headers
    )


async def _exchange(
    stream: Stream, method: Method, path: str, host: str, *, read_body: bool
) -> tuple[h11.Response, bytes, bool]:
    conn, data = _request_bytes(method, path, host)
    try:
        await stream.write(data)
    except OSError as exc:
        raise HttpError("connect", str(exc)) from None
    head = await _read_head(stream, conn)
    if not read_body:
        return head, b"", True
    body, truncated = await _read_body(stream, conn)
    return head, body, truncated


async def http_request(
    t: NetTransport,
    ip: str,
    port: int,
    *,
    scheme: Scheme,
    host: str | None,
    path: str,
    method: Method = "GET",
    purpose: str = "http",
    host_port: int | None = None,
    read_body: bool = True,
) -> HttpResponse:
    """One request to `ip:port` on a fresh connection; the body stays in the returned value.

    `host_port` is the port named in `Host` when it differs from the dialled one (test slots
    map a plan port to another real port); `read_body=False` reads the status line and headers
    only (status-only identification probes).
    """
    if method not in ("GET", "HEAD"):
        raise ValueError(f"method {method!r} is not allowed")
    if "?" in path or "#" in path or not path.startswith("/"):
        raise ValueError(f"path {path!r} is not a plain absolute path")
    t.session.count("http")
    t.ledger.totals.http_requests += 1
    header_host = host_header(host, ip, host_port if host_port is not None else port, scheme)
    tls = scheme == "https"
    sni = host if host and tls and not _is_ip(host) else None
    connect_timeout = t.caps.connect_timeout_s + (transport.TLS_HANDSHAKE_TIMEOUT_S if tls else 0)
    async with t.http_slot(ip):
        try:
            async with t.connect(
                ip,
                port,
                purpose=purpose,
                proto="http",
                ssl_ctx=tls_context() if tls else None,
                server_hostname=sni,
                timeout=connect_timeout,
                log=False,
            ) as stream:
                started = time.monotonic()

                def elapsed() -> int:
                    return stream.connect_ms + round((time.monotonic() - started) * 1000)

                try:
                    head, body, truncated = await _exchange(
                        stream, method, path, header_host, read_body=read_body
                    )
                except HttpError as exc:
                    t.ledger.add(ip, port, "http", outcome="error", ms=elapsed(), detail=exc.reason)
                    raise
                except BaseException:
                    t.ledger.add(ip, port, "http", outcome="error", ms=elapsed(), detail="stopped")
                    raise
                ms = elapsed()
                t.ledger.add(
                    ip,
                    port,
                    "http",
                    outcome=str(head.status_code),
                    ms=ms,
                    detail=f"{method} {path}",
                )
        except (EgressDenied, HttpError):
            raise
        except TimeoutError:  # the connect (or the TLS handshake) took too long
            raise HttpError("timeout", "no connection in time") from None
        except OSError as exc:  # refused, reset, unreachable, a TLS error
            raise HttpError("connect", str(exc)) from None
    return HttpResponse(
        status=head.status_code,
        reason=bytes(head.reason).decode("latin-1"),
        headers=_decode_headers(head),
        body=body,
        truncated=truncated,
        ms=ms,
    )
