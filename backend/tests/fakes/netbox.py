"""Fake TCP, TLS and HTTP services on 127.0.0.1 for the network module's tests.

`NetBox` runs one asyncio loop in a daemon thread and serves each added `FakeService` on its
own `127.0.0.1:0` listener. Tests address services by their *plan port* (the port the scan
plan names, e.g. 6379) and the box maps each plan port to the real port it got (`slots()`,
`slots_env()` for `VIBESCAN_NETWORK_TEST_SLOTS`). Every fake speaks an exact, fixed script:
any byte outside it is appended to the service's `violations`, so a test can prove that
VibeScan sent exactly what it may send and nothing else. `VulnerableBox` is the acceptance
box; `python -m tests.fakes.netbox --serve` starts it by hand (127.0.0.1 only).

Each service records what it saw: `received_all`, `conns` (`Conn(opened_at, closed_at,
received)`, `time.monotonic()` stamps), `open_now`, `peak_concurrent`; HTTP ones also
`requests` (method, target) and `seen_headers` (lower-cased names); TLS ones `server_names`
(the SNI of every handshake, None when the client sent none). `conns` grows on the box loop's
thread, so a test counting a connect-only client's connections reads it through
`NetBox.wait_conns(service, n)`, never bare right after the client closed.
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import http
import inspect
import socket
import ssl
import struct
import threading
import time
from collections.abc import Awaitable, Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field

from tests.fakes.tls_certs import CertPair, TestPki, make_pki, server_context

HOST = "127.0.0.1"
CALL_TIMEOUT_S = 5.0
STOP_TIMEOUT_S = 1.0
_POLL_S = 0.005
_READ_CHUNK = 65536
_HEADER_LIMIT = 64 * 1024
_BODY_LIMIT = 1024 * 1024
_WRITE_CHUNK = 256 * 1024

Response = tuple[int, Mapping[str, str], bytes]
Router = Callable[[str], Response | Awaitable[Response]]


@dataclass
class Conn:
    """One accepted connection as the fake saw it."""

    opened_at: float
    closed_at: float | None
    received: bytes = field(default=b"")


class Wire:
    """A connection's byte stream; every byte read off the socket is recorded on arrival."""

    def __init__(
        self,
        service: FakeService,
        conn: Conn,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        self._service = service
        self._conn = conn
        self._reader = reader
        self._writer = writer
        self._buf = bytearray()
        self._eof = False

    @property
    def pending(self) -> bytes:
        """Bytes received but not consumed yet."""
        return bytes(self._buf)

    async def _fill(self) -> bool:
        if self._eof:
            return False
        data = await self._reader.read(_READ_CHUNK)
        if not data:
            self._eof = True
            return False
        self._conn.received += data
        self._service._received += data
        self._buf += data
        return True

    def _take(self, n: int | None = None) -> bytes:
        n = len(self._buf) if n is None else min(n, len(self._buf))
        out = bytes(self._buf[:n])
        del self._buf[:n]
        return out

    async def read(self) -> bytes:
        """Whatever is available (waiting for at least one byte); b"" at end of stream."""
        if not self._buf:
            await self._fill()
        return self._take()

    async def read_until(self, sep: bytes, limit: int = _READ_CHUNK) -> bytes:
        """Up to and including `sep`; the partial rest at end of stream or past `limit`."""
        while True:
            i = self._buf.find(sep)
            if i >= 0:
                return self._take(i + len(sep))
            if len(self._buf) >= limit or not await self._fill():
                return self._take()

    async def readline(self) -> bytes:
        return await self.read_until(b"\n")

    async def read_exactly(self, n: int) -> bytes:
        """`n` bytes, or fewer at end of stream."""
        while len(self._buf) < n and await self._fill():
            pass
        return self._take(n)

    async def send(self, data: bytes) -> None:
        for i in range(0, len(data), _WRITE_CHUNK):
            self._writer.write(data[i : i + _WRITE_CHUNK])
            await self._writer.drain()


class FakeService:
    """Base class: a listener plus per-connection bookkeeping; subclasses implement `handle`."""

    def __init__(self, name: str, *, tls: ssl.SSLContext | None = None) -> None:
        self.name = name
        self.tls = tls
        self.port = 0
        self.plan_port = 0
        self.open_now = 0
        self.peak_concurrent = 0
        self.conns: list[Conn] = []
        self.violations: list[str] = []
        self.server_names: list[str | None] = []
        self._received = bytearray()
        self._server: asyncio.Server | None = None
        self._writers: set[asyncio.StreamWriter] = set()
        self._tasks: set[asyncio.Task] = set()
        self._sni_context: ssl.SSLContext | None = None

    def __repr__(self) -> str:
        return f"<{type(self).__name__} {self.name} plan={self.plan_port} port={self.port}>"

    @property
    def received_all(self) -> bytes:
        """Every byte every client sent, in arrival order."""
        return bytes(self._received)

    @property
    def running(self) -> bool:
        return self._server is not None

    def flag(self, data: bytes) -> None:
        """Record bytes outside the service's script."""
        self.violations.append(repr(bytes(data)))

    async def handle(self, wire: Wire) -> None:
        raise NotImplementedError

    async def _start(self, tls: ssl.SSLContext | None) -> None:
        if self._server is not None:
            raise ValueError(f"{self!r} is already running")
        self._server = await asyncio.start_server(self._on_client, host=HOST, port=0, ssl=tls)
        self.port = self._server.sockets[0].getsockname()[1]

    async def _on_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        task = asyncio.current_task()
        if task is not None:
            self._tasks.add(task)
        conn = Conn(opened_at=time.monotonic(), closed_at=None)
        self.conns.append(conn)
        self._writers.add(writer)
        self.open_now += 1
        self.peak_concurrent = max(self.peak_concurrent, self.open_now)
        clean = False
        try:
            await self.handle(Wire(self, conn, reader, writer))
            clean = True
        except asyncio.CancelledError:
            pass  # the box is stopping this service
        except OSError:
            pass  # the client went away mid-exchange (ssl.SSLError included)
        except Exception as exc:  # a defect in the fake: surface it where tests look
            self.violations.append(f"fake error: {exc!r}")
        finally:
            self.open_now -= 1
            conn.closed_at = time.monotonic()
            self._writers.discard(writer)
            if task is not None:
                self._tasks.discard(task)
            if clean:
                writer.close()
            else:
                writer.transport.abort()

    async def _stop(self) -> None:
        server, self._server = self._server, None
        if server is None:
            return
        server.close()
        abort_clients = getattr(server, "abort_clients", None)  # Python 3.13+
        if abort_clients is not None:
            abort_clients()  # also TLS clients still in their handshake
        for writer in list(self._writers):
            writer.transport.abort()
        tasks = list(self._tasks)
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        with contextlib.suppress(TimeoutError):
            await asyncio.wait_for(server.wait_closed(), STOP_TIMEOUT_S)


class ScriptedService(FakeService):
    """Sends `banner` first, then answers exact lines from `replies`; `closers` end the session.

    With no replies at all, any byte received is a violation. A line not in `replies` is a
    violation and ends the connection.
    """

    def __init__(
        self,
        name: str,
        *,
        banner: bytes = b"",
        replies: Mapping[bytes, bytes] | None = None,
        closers: Sequence[bytes] = (),
    ) -> None:
        super().__init__(name)
        self.banner = banner
        self.replies = dict(replies or {})
        self.closers = frozenset(closers)

    async def handle(self, wire: Wire) -> None:
        if self.banner:
            await wire.send(self.banner)
        if not self.replies:
            if data := await wire.read():
                self.flag(data)
            return
        while line := await wire.readline():
            reply = self.replies.get(line)
            if reply is None:
                self.flag(line)
                return
            await wire.send(reply)
            if line in self.closers:
                return


class SilentService(FakeService):
    """Accepts and never sends; closes after `hold_s` when given. Bytes received are violations."""

    def __init__(self, hold_s: float | None = None) -> None:
        super().__init__("silent")
        self.hold_s = hold_s

    async def handle(self, wire: Wire) -> None:
        async def listen() -> None:
            while data := await wire.read():
                self.flag(data)

        if self.hold_s is None:
            await listen()
        else:
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(listen(), self.hold_s)


PG_SSL_REQUEST = bytes.fromhex("0000000804d2162f")


class PostgresService(FakeService):
    """Answers the 8-byte SSLRequest with `N`; nothing else is part of the script."""

    def __init__(self) -> None:
        super().__init__("postgres")

    async def handle(self, wire: Wire) -> None:
        first = await wire.read_exactly(len(PG_SSL_REQUEST))
        if not first:
            return
        if first != PG_SSL_REQUEST:
            self.flag(first)
            return
        await wire.send(b"N")
        if data := await wire.read():
            self.flag(data)


# ---- HTTP ------------------------------------------------------------------------------------

TEXT = "text/plain; charset=utf-8"
HTML = "text/html; charset=utf-8"
JSON = "application/json"


def page(status: int, content_type: str, body: str | bytes, **headers: str) -> Response:
    """A route result: status, headers (Content-Type first) and body."""
    data = body.encode() if isinstance(body, str) else body
    return status, {"Content-Type": content_type, **_header_names(headers)}, data


def _header_names(headers: Mapping[str, str]) -> dict[str, str]:
    return {k.replace("_", "-"): v for k, v in headers.items()}


NOT_FOUND = page(404, TEXT, "Not Found")


def _status_line(status: int) -> str:
    try:
        reason = http.HTTPStatus(status).phrase
    except ValueError:
        reason = "Status"
    return f"HTTP/1.1 {status} {reason}"


class HttpService(FakeService):
    """A minimal HTTP/1.1 server: one request per connection, then close.

    A method other than GET/HEAD, a `?` in the target or a request body is a violation, recorded
    as `"<METHOD> <target>"`; the request is still answered. HEAD gets the headers only.
    """

    def __init__(
        self,
        name: str,
        router: Router,
        *,
        headers: Mapping[str, str] | None = None,
        tls: ssl.SSLContext | None = None,
    ) -> None:
        super().__init__(name, tls=tls)
        self.router = router
        self.headers = dict(headers or {})
        self.requests: list[tuple[str, str]] = []
        self.seen_headers: list[dict[str, str]] = []

    async def handle(self, wire: Wire) -> None:
        head = await wire.read_until(b"\r\n\r\n", _HEADER_LIMIT)
        if not head:
            return
        if not head.endswith(b"\r\n\r\n"):
            self.flag(head)
            return
        lines = head[:-4].decode("latin-1").split("\r\n")
        parts = lines[0].split(" ")
        if len(parts) != 3 or not parts[2].startswith("HTTP/1."):
            self.flag(head)
            await wire.send(self._encode("GET", page(400, TEXT, "Bad Request")))
            return
        method, target, _version = parts
        headers: dict[str, str] = {}
        for line in lines[1:]:
            name, sep, value = line.partition(":")
            if not sep or not name.strip():
                self.flag(line.encode("latin-1"))
                continue
            key, value = name.strip().lower(), value.strip()
            headers[key] = f"{headers[key]}, {value}" if key in headers else value
        self.requests.append((method, target))
        self.seen_headers.append(headers)
        body = await self._read_body(wire, headers)
        if method not in ("GET", "HEAD") or "?" in target or body:
            self.violations.append(f"{method} {target}")
        result = self.router(target.split("?", 1)[0])
        if inspect.isawaitable(result):
            result = await result
        await wire.send(self._encode(method, result))

    async def _read_body(self, wire: Wire, headers: Mapping[str, str]) -> bytes:
        body = wire.pending
        length = headers.get("content-length", "").strip()
        if length.isdigit() and int(length) > len(body):
            body += await wire.read_exactly(min(int(length), _BODY_LIMIT) - len(body))
        if "transfer-encoding" in headers:
            body = body or b"<chunked>"
        return body

    def _encode(self, method: str, result: Response) -> bytes:
        status, route_headers, body = result
        lines = [_status_line(status)]
        merged = {**self.headers, **route_headers}
        merged.setdefault("Content-Type", TEXT)
        lines += [f"{k}: {v}" for k, v in merged.items() if k.lower() != "content-length"]
        lines += [f"Content-Length: {len(body)}", "Connection: close"]
        head = ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1")
        return head if method == "HEAD" else head + body


def _table(routes: Mapping[str, Response]) -> Router:
    table = dict(routes)

    def route(path: str) -> Response:
        return table.get(path, NOT_FOUND)

    return route


def _counted_login(answer: Callable[[int], Response | Awaitable[Response]]) -> Router:
    """`/login` answered by `answer(n)` for its n-th request (1-based); other paths 404."""
    count = 0

    def route(path: str) -> Response | Awaitable[Response]:
        nonlocal count
        if path != "/login":
            return NOT_FOUND
        count += 1
        return answer(count)

    return route


PASSWORD_FORM = "<form><input name=user><input type=password name=pw></form>"
LOGIN_PAGE = page(200, HTML, f"<html><title>Sign in</title>{PASSWORD_FORM}</html>")
DOTENV = "APP_NAME=shop\nJWT_SECRET=fake-jwt-secret-value\nDATABASE_URL=postgres://u:fake-db-password@db/x\n"

APP_ROUTES: dict[str, Response] = {
    "/": page(200, HTML, f"<html><title>Shop login</title>{PASSWORD_FORM}</html>"),
    "/.env": page(200, TEXT, DOTENV),
    "/.git/HEAD": page(200, TEXT, "ref: refs/heads/main\n"),
    "/actuator/env": page(200, JSON, '{"activeProfiles":[],"propertySources":[]}'),
    "/phpmyadmin/": page(
        200,
        HTML,
        "<html><title>phpMyAdmin</title><form><input name=pma_username>"
        "<input type=password name=pma_password></form></html>",
    ),
    "/docs": page(200, HTML, '<title>Swagger UI</title><div id="swagger-ui"></div>'),
    "/openapi.json": page(200, JSON, '{"openapi":"3.1.0","info":{}}'),
    "/graphql": page(200, HTML, "<title>GraphQL Playground</title>"),
    "/metrics": page(200, "text/plain; version=0.0.4", "# HELP up 1\n# TYPE up gauge\nup 1\n"),
    "/login": LOGIN_PAGE,
}


def http_app() -> HttpService:
    """A shop with a login page and every well-known exposed path the HTTP phase looks for."""
    return HttpService(
        "http_app",
        _table(APP_ROUTES),
        headers={"Server": "fakehttpd/2.4.1", "X-Powered-By": "Express"},
    )


def http_spa() -> HttpService:
    """A single-page app: every path answers 200 with the same shell."""
    shell = page(200, HTML, "<html><title>App</title><div id=root></div></html>")
    return HttpService("http_spa", lambda _path: shell)


def http_limited(limit: int = 5) -> HttpService:
    """`/login` 200 for the first `limit` requests, then 429 with `Retry-After: 30`."""
    too_many = page(429, TEXT, "Too Many Requests", Retry_After="30")
    return HttpService(
        "http_limited", _counted_login(lambda n: LOGIN_PAGE if n <= limit else too_many)
    )


def http_flaky(fail_at: int = 3) -> HttpService:
    """`/login` 200 until request `fail_at`, 500 from then on."""
    failed = page(500, TEXT, "Internal Server Error")
    return HttpService(
        "http_flaky", _counted_login(lambda n: failed if n >= fail_at else LOGIN_PAGE)
    )


def http_slow_login(slow_from: int = 4, delay_s: float = 0.4) -> HttpService:
    """`/login` 200, answered `delay_s` late from request `slow_from` on."""

    async def answer(n: int) -> Response:
        if n >= slow_from:
            await asyncio.sleep(delay_s)
        return LOGIN_PAGE

    return HttpService("http_slow_login", _counted_login(answer))


def http_rate_headers() -> HttpService:
    """`/login` 200 with `RateLimit-Limit: 100` and `RateLimit-Remaining: 99`."""
    status, headers, body = LOGIN_PAGE
    rated = (status, {**headers, "RateLimit-Limit": "100", "RateLimit-Remaining": "99"}, body)
    return HttpService("http_rate_headers", _counted_login(lambda _n: rated))


BIG_BODY_BYTES = 10 * 1024 * 1024


def http_big() -> HttpService:
    """`/` 200 with a 10 MiB body and a correct Content-Length."""
    return HttpService("http_big", _table({"/": page(200, TEXT, b"x" * BIG_BODY_BYTES)}))


def http_redirect() -> HttpService:
    """`/` redirects off-site, `/admin` to `/login`."""
    return HttpService(
        "http_redirect",
        _table(
            {
                "/": page(302, TEXT, b"", Location="https://elsewhere.test/login"),
                "/admin": page(302, TEXT, b"", Location="/login"),
            }
        ),
    )


def docker() -> HttpService:
    """An unauthenticated Docker Engine API: `/_ping` and `/version`."""
    return HttpService(
        "docker",
        _table(
            {
                "/_ping": page(200, TEXT, "OK"),
                "/version": page(200, JSON, '{"Version":"24.0.7","ApiVersion":"1.43"}'),
            }
        ),
    )


def http_routes(routes: dict[str, tuple[int, dict[str, str], bytes]]) -> HttpService:
    """Generic: each path answers its (status, headers, body); anything else 404."""
    return HttpService("http_routes", _table(routes))


def tls_http(pair: CertPair, **server_context_kwargs: object) -> HttpService:
    """HTTPS on `server_context(pair, ...)`: `/` 200 `<title>hello</title>`, 404 otherwise."""
    ctx = server_context(pair, **server_context_kwargs)
    return HttpService("tls_http", _table({"/": page(200, HTML, "<title>hello</title>")}), tls=ctx)


# ---- line and binary protocols ---------------------------------------------------------------


def ssh() -> ScriptedService:
    return ScriptedService("ssh", banner=b"SSH-2.0-OpenSSH_9.6\r\n")


def ftp() -> ScriptedService:
    return ScriptedService(
        "ftp",
        banner=b"220 fake ftpd ready\r\n",
        replies={
            b"FEAT\r\n": b"211-Features:\r\n PASV\r\n UTF8\r\n211 End\r\n",
            b"QUIT\r\n": b"221 Bye\r\n",
        },
        closers=(b"QUIT\r\n",),
    )


def smtp() -> ScriptedService:
    return ScriptedService(
        "smtp",
        banner=b"220 fake.smtp ESMTP\r\n",
        replies={
            b"EHLO vibescan.invalid\r\n": b"250-fake.smtp\r\n250-AUTH PLAIN LOGIN\r\n250 SIZE 1000000\r\n",
            b"QUIT\r\n": b"221 2.0.0 Bye\r\n",
        },
        closers=(b"QUIT\r\n",),
    )


def pop3() -> ScriptedService:
    return ScriptedService(
        "pop3",
        banner=b"+OK fake\r\n",
        replies={b"CAPA\r\n": b"+OK\r\nUSER\r\n.\r\n", b"QUIT\r\n": b"+OK bye\r\n"},
        closers=(b"QUIT\r\n",),
    )


def imap() -> ScriptedService:
    return ScriptedService(
        "imap",
        banner=b"* OK fake\r\n",
        replies={
            b"a1 CAPABILITY\r\n": b"* CAPABILITY IMAP4rev1 AUTH=PLAIN\r\na1 OK\r\n",
            b"a2 LOGOUT\r\n": b"* BYE\r\na2 OK\r\n",
        },
        closers=(b"a2 LOGOUT\r\n",),
    )


def telnet() -> ScriptedService:
    """IAC DO ECHO then a login prompt; any byte received is a violation."""
    return ScriptedService("telnet", banner=b"\xff\xfd\x01login: ")


def vnc() -> ScriptedService:
    return ScriptedService("vnc", banner=b"RFB 003.008\n")


CLIENT_SSL = 0x0800


def mysql_greeting(*, ssl: bool = False) -> bytes:
    """A MySQL protocol-10 handshake packet for server version 8.0.36."""
    caps = 0xDFFF_F7FF | (CLIENT_SSL if ssl else 0)
    salt = b"0123456789abcdefghij"  # 20 bytes of auth-plugin data
    payload = (
        b"\x0a"
        + b"8.0.36\x00"
        + struct.pack("<I", 8)  # connection id
        + salt[:8]
        + b"\x00"
        + struct.pack("<H", caps & 0xFFFF)
        + b"\xff"  # utf8mb4_0900_ai_ci
        + struct.pack("<H", 0x0002)  # SERVER_STATUS_AUTOCOMMIT
        + struct.pack("<H", caps >> 16)
        + bytes([len(salt) + 1])
        + b"\x00" * 10
        + salt[8:]
        + b"\x00"
        + b"caching_sha2_password\x00"
    )
    return struct.pack("<I", len(payload))[:3] + b"\x00" + payload


def mysql(ssl: bool = False) -> ScriptedService:
    """Sends the greeting (CLIENT_SSL only when `ssl`); any byte received is a violation."""
    return ScriptedService("mysql", banner=mysql_greeting(ssl=ssl))


def redis(auth: bool = False) -> ScriptedService:
    reply = b"-NOAUTH Authentication required.\r\n" if auth else b"+PONG\r\n"
    return ScriptedService("redis", replies={b"PING\r\n": reply})


def memcached() -> ScriptedService:
    return ScriptedService("memcached", replies={b"version\r\n": b"VERSION 1.6.21\r\n"})


def postgres() -> PostgresService:
    return PostgresService()


def silent(hold_s: float | None = None) -> SilentService:
    return SilentService(hold_s)


# ---- the box ---------------------------------------------------------------------------------


def _record_sni(ctx: ssl.SSLContext, service: FakeService) -> None:
    """Chain an SNI recorder in front of `ctx`'s own callback (once per service and context)."""
    if service._sni_context is ctx:
        return
    service._sni_context = ctx
    previous = ctx.sni_callback

    def record(obj: object, name: str | None, inner: ssl.SSLContext) -> int | None:
        service.server_names.append(name)
        return previous(obj, name, inner) if previous is not None else None

    ctx.sni_callback = record


class NetBox:
    """A context manager serving fake services on 127.0.0.1 from one loop in a daemon thread."""

    def __init__(self) -> None:
        self._loop: asyncio.AbstractEventLoop | None = None
        self._thread: threading.Thread | None = None
        self._slots: dict[int, int] = {}
        self._services: dict[int, FakeService] = {}
        self._started: list[FakeService] = []

    def __enter__(self) -> NetBox:
        self.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def start(self) -> None:
        if self._loop is not None:
            return
        loop = asyncio.new_event_loop()
        ready = threading.Event()

        def run() -> None:
            asyncio.set_event_loop(loop)
            loop.call_soon(ready.set)
            loop.run_forever()

        self._loop = loop
        self._thread = threading.Thread(target=run, name="netbox-loop", daemon=True)
        self._thread.start()
        if not ready.wait(CALL_TIMEOUT_S):
            raise RuntimeError("the NetBox loop did not start")

    def close(self) -> None:
        """Stop every service and close every client socket, then the loop."""
        loop, self._loop = self._loop, None
        if loop is None:
            return
        try:
            asyncio.run_coroutine_threadsafe(self._shutdown(), loop).result(CALL_TIMEOUT_S)
        finally:
            loop.call_soon_threadsafe(loop.stop)
            if self._thread is not None:
                self._thread.join(CALL_TIMEOUT_S)
            loop.close()

    async def _shutdown(self) -> None:
        await asyncio.gather(*(s._stop() for s in self._started), return_exceptions=True)
        current = asyncio.current_task()
        rest = [t for t in asyncio.all_tasks() if t is not current]
        for task in rest:
            task.cancel()
        await asyncio.gather(*rest, return_exceptions=True)
        for _ in range(3):  # let aborted transports run their connection_lost callbacks
            await asyncio.sleep(0)

    def _call(self, fn: Callable[..., Awaitable[object]], *args: object) -> object:
        if self._loop is None:
            raise RuntimeError("the NetBox is not started (use it as a context manager)")
        return asyncio.run_coroutine_threadsafe(fn(*args), self._loop).result(CALL_TIMEOUT_S)

    def _free_slot(self, plan_port: int) -> None:
        current = self._services.get(plan_port)
        if current is not None and current.running:
            raise ValueError(f"plan port {plan_port} is served by {current!r}; stop it first")
        self._slots.pop(plan_port, None)

    def add(
        self, service: FakeService, *, plan_port: int, tls: ssl.SSLContext | None = None
    ) -> FakeService:
        """Start `service` on a fresh 127.0.0.1 port standing in for `plan_port`."""
        if service.running:
            raise ValueError(f"{service!r} is already running")
        self._free_slot(plan_port)
        context = tls or service.tls
        if context is not None:
            _record_sni(context, service)
        service.plan_port = plan_port
        self._call(service._start, context)
        self._services[plan_port] = service
        self._slots[plan_port] = service.port
        if service not in self._started:
            self._started.append(service)
        return service

    def stop(self, service: FakeService) -> None:
        """Close the service's listener and its connections; its slot keeps the (now closed) port."""
        self._call(service._stop)

    def wait_conns(self, service: FakeService, n: int, timeout_s: float = 2.0) -> int:
        """Poll from the test thread until `service` has seen `n` connections; return the count.

        A client's connect completes in the kernel before the box loop runs its accept callback
        (the callback is what appends to `conns`), so a bare `len(service.conns)` read right after
        the client closed a connect-only socket can still see the old count. On timeout the
        count seen so far is returned, so `assert box.wait_conns(s, 1) == 1` fails with it.
        """
        deadline = time.monotonic() + timeout_s
        while len(service.conns) < n and time.monotonic() < deadline:
            time.sleep(_POLL_S)
        return len(service.conns)

    def closed_port(self) -> int:
        """A loopback port nothing listens on (bound to 127.0.0.1:0, read, closed)."""
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind((HOST, 0))
            return s.getsockname()[1]

    def close_slot(self, plan_port: int) -> int:
        """Map `plan_port` to a closed port and return it."""
        self._free_slot(plan_port)
        self._services.pop(plan_port, None)
        port = self.closed_port()
        self._slots[plan_port] = port
        return port

    def slots(self) -> dict[int, int]:
        """Plan port → real port, in `add` / `close_slot` order."""
        return dict(self._slots)

    def slots_env(self) -> str:
        """The slots as `VIBESCAN_NETWORK_TEST_SLOTS` wants them: `"22=50001,6379=50002"`."""
        return ",".join(f"{plan}={real}" for plan, real in self._slots.items())

    def services(self) -> list[FakeService]:
        """The service of every non-closed slot (stopped ones included)."""
        return list(self._services.values())

    def service(self, plan_port: int) -> FakeService:
        try:
            return self._services[plan_port]
        except KeyError:
            raise KeyError(f"no service on plan port {plan_port}") from None


class VulnerableBox(NetBox):
    """The acceptance box: every exposed service the spec's acceptance scan must find."""

    closed_plan_ports = (3306, 27017)

    def __init__(self, pki: TestPki | None = None) -> None:
        super().__init__()
        self.pki = pki

    def _fakes(self, pki: TestPki) -> Iterator[tuple[int, FakeService]]:
        yield 22, ssh()
        yield 21, ftp()
        yield 25, smtp()
        yield 23, telnet()
        yield 6379, redis()
        yield 11211, memcached()
        yield 5432, postgres()
        yield 2375, docker()
        yield 8080, http_app()
        yield 80, http_limited(limit=5)
        yield 443, tls_http(pki.expired_self_signed)

    def start(self) -> None:
        if self._loop is not None:
            return
        super().start()
        try:
            self.pki = self.pki or make_pki()
            for plan_port, fake in self._fakes(self.pki):
                self.add(fake, plan_port=plan_port)
            for plan_port in self.closed_plan_ports:
                self.close_slot(plan_port)
        except BaseException:
            self.close()
            raise


def _serve_forever() -> None:
    while True:
        time.sleep(1)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m tests.fakes.netbox",
        description="Serve the VibeScan vulnerable test box on 127.0.0.1.",
    )
    parser.add_argument("--serve", action="store_true", help="serve until Ctrl+C")
    args = parser.parse_args(argv)
    if not args.serve:
        parser.print_help()
        return 2
    with VulnerableBox() as box:
        names = {s.plan_port: s.name for s in box.services()}
        for plan, real in box.slots().items():
            print(f"{plan:>6} {names.get(plan, 'closed'):<14} {HOST}:{real}", flush=True)
        print(f"VIBESCAN_NETWORK_TEST_SLOTS={box.slots_env()}", flush=True)
        print("Serving on 127.0.0.1 only. Press Ctrl+C to stop.", flush=True)
        with contextlib.suppress(KeyboardInterrupt):
            _serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
