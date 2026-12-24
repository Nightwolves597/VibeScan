"""The fake services. Each only reads, records and answers with fixed text.

Nothing an attacker sends is run, opened or looked up, and no listener ever connects out.
"""

from __future__ import annotations

import asyncio
import re
import struct
from collections.abc import Awaitable, Callable
from contextlib import suppress
from urllib.parse import parse_qs, unquote, urlsplit

from app.honeypot import pages
from app.honeypot.recorder import Recorder, clean_ip

MAX_CONNECTIONS = 64
MAX_PER_IP = 16
IDLE_S = 30.0
SESSION_S = 300.0
SLOW_S = 5.0
MAX_LINE = 1024
MAX_HEAD = 16 * 1024
MAX_BODY = 8 * 1024
MAX_TRIES = 6
MAX_COMMANDS = 50


class Gate:
    """Who may connect right now: caps the open connections and drops blocked addresses."""

    def __init__(self, recorder: Recorder) -> None:
        self.recorder = recorder
        self.open: dict[str, int] = {}

    def enter(self, ip: str) -> bool:
        if self.recorder.is_blocked(ip):
            self.recorder.dropped += 1
            return False
        if sum(self.open.values()) >= MAX_CONNECTIONS or self.open.get(ip, 0) >= MAX_PER_IP:
            return False
        self.open[ip] = self.open.get(ip, 0) + 1
        return True

    def leave(self, ip: str) -> None:
        left = self.open.get(ip, 0) - 1
        if left > 0:
            self.open[ip] = left
        else:
            self.open.pop(ip, None)


class Visitor:
    """One connection: bounded reads, writes, and logins that are recorded and refused."""

    def __init__(
        self,
        ip: str,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        recorder: Recorder,
    ) -> None:
        self.ip = ip
        self.reader = reader
        self.writer = writer
        self.recorder = recorder

    async def line(self) -> bytes | None:
        """The next line without its ending; None at the end or when the line is too long."""
        try:
            raw = await asyncio.wait_for(self.reader.readuntil(b"\n"), IDLE_S)
        except asyncio.IncompleteReadError as exc:
            raw = exc.partial
            if not raw:
                return None
        except (asyncio.LimitOverrunError, TimeoutError):
            return None
        return raw.rstrip(b"\r\n")

    async def send(self, data: bytes) -> None:
        self.writer.write(data)
        await asyncio.wait_for(self.writer.drain(), IDLE_S)

    async def login(self, **what: str | bytes | None) -> bool:
        """Record one login try. False when the visitor is now blocked."""
        self.recorder.record(self.ip, "login", **what)
        if self.recorder.response == "slow":
            await asyncio.sleep(SLOW_S)
        return not self.recorder.is_blocked(self.ip)


Handler = Callable[[Visitor, dict[str, str]], Awaitable[None]]


async def ftp(v: Visitor, options: dict[str, str]) -> None:
    user: bytes | None = None
    tries = 0
    await v.send(b"220 (vsFTPd 3.0.5)\r\n")
    for _ in range(MAX_COMMANDS):
        if (line := await v.line()) is None:
            return
        verb, _, arg = line.partition(b" ")
        match verb.upper():
            case b"USER":
                user = arg
                await v.send(b"331 Please specify the password.\r\n")
            case b"PASS" if user is None:
                await v.send(b"503 Login with USER first.\r\n")
            case b"PASS":
                tries += 1
                if not await v.login(username=user, password=arg) or tries >= MAX_TRIES:
                    return
                user = None
                await v.send(b"530 Login incorrect.\r\n")
            case b"QUIT":
                await v.send(b"221 Goodbye.\r\n")
                return
            case _:
                await v.send(b"530 Please login with USER and PASS.\r\n")


TELNET_GREETING = {
    "router": (b"\r\nBroadband Router\r\n", b"Login: "),
    "camera": (b"\r\nIPCamera\r\n", b"(none) login: "),
    "linux": (b"\r\nUbuntu 22.04.4 LTS\r\n", b"web-01 login: "),
}
_TELNET_CONTROL = re.compile(rb"\xff(?:\xfa.*?\xff\xf0|[\xfb-\xfe].|[^\xfa-\xff])", re.DOTALL)


async def telnet(v: Visitor, options: dict[str, str]) -> None:
    greeting, prompt = TELNET_GREETING[options["device"]]
    await v.send(greeting)

    async def ask(text: bytes) -> bytes | None:
        await v.send(text)
        raw = await v.line()
        return None if raw is None else _TELNET_CONTROL.sub(b"", raw).strip(b"\0\r")

    for _ in range(MAX_TRIES):
        user = await ask(prompt)
        if user is None:
            return
        await v.send(b"\xff\xfb\x01")  # we echo, so the client hides the password
        password = await ask(b"Password: ")
        await v.send(b"\xff\xfc\x01\r\n")
        if password is None or not await v.login(username=user, password=password):
            return
        await v.send(b"\r\nLogin incorrect\r\n")


def mysql_username(payload: bytes) -> bytes | None:
    """The user name in a HandshakeResponse41: 32 fixed bytes, then the name and a zero."""
    if len(payload) < 33 or not struct.unpack_from("<I", payload)[0] & 0x200:
        return None
    name, zero, _ = payload[32:].partition(b"\0")
    return name if zero else None


async def mysql(v: Visitor, options: dict[str, str]) -> None:
    def packet(seq: int, payload: bytes) -> bytes:
        return struct.pack("<I", len(payload))[:3] + bytes([seq]) + payload

    caps = 0x00080000 | 0x8000 | 0x0200 | 0x1  # plugin auth, secure connection, protocol 4.1
    salt = b"k3Vd9QmZ" + b"r7TnX2pLw8Yc"
    await v.send(
        packet(
            0,
            b"\x0a8.0.36\0"
            + struct.pack("<I", 1187)
            + salt[:8]
            + b"\0"
            + struct.pack("<HBHHB", caps & 0xFFFF, 0xFF, 2, caps >> 16, 21)
            + bytes(10)
            + salt[8:]
            + b"\0mysql_native_password\0",
        )
    )
    head = await asyncio.wait_for(v.reader.readexactly(4), IDLE_S)
    size = int.from_bytes(head[:3], "little")
    if size > MAX_BODY:
        return
    user = mysql_username(await asyncio.wait_for(v.reader.readexactly(size), IDLE_S))
    if user is None:
        v.recorder.record(v.ip, "connect", detail="Connected without a readable user name")
        return
    if await v.login(username=user):
        text = b"Access denied for user '" + user[:64] + b"'@'" + v.ip.encode() + b"'"
        await v.send(
            packet(head[3] + 1 & 0xFF, b"\xff" + struct.pack("<H", 1045) + b"#28000" + text)
        )


async def redis_command(v: Visitor) -> list[bytes] | None:
    line = await v.line()
    if line is None:
        return None
    if not line.startswith(b"*"):
        return line.split()[:32]
    try:
        count = int(line[1:])
        if not 0 <= count <= 32:
            return None
        parts: list[bytes] = []
        for _ in range(count):
            header = await v.line()
            if header is None or not header.startswith(b"$"):
                return None
            size = int(header[1:])
            if not 0 <= size <= MAX_BODY:
                return None
            body = await asyncio.wait_for(v.reader.readexactly(size + 2), IDLE_S)
            parts.append(body[:-2])
        return parts
    except ValueError:
        return None


async def redis(v: Visitor, options: dict[str, str]) -> None:
    for _ in range(MAX_COMMANDS):
        parts = await redis_command(v)
        if parts is None:
            return
        if not parts:
            continue
        verb = parts[0].upper()
        if verb == b"AUTH" and len(parts) in (2, 3):
            user = parts[1] if len(parts) == 3 else b"default"
            if not await v.login(username=user, password=parts[-1]):
                return
            await v.send(b"-WRONGPASS invalid username-password pair or user is disabled.\r\n")
        elif verb == b"QUIT":
            await v.send(b"+OK\r\n")
            return
        else:
            v.recorder.record(v.ip, "command", detail=b" ".join(parts))
            await v.send(b"-NOAUTH Authentication required.\r\n")


async def custom(v: Visitor, options: dict[str, str]) -> None:
    if options["greeting"]:
        await v.send(options["greeting"].encode() + b"\r\n")
    try:
        data = await asyncio.wait_for(v.reader.read(MAX_LINE), IDLE_S)
    except TimeoutError:
        data = b""
    if data:
        v.recorder.record(v.ip, "request", detail=data)
    else:
        v.recorder.record(v.ip, "connect", detail="Connected and sent nothing")


ATTACK_SIGNS = (
    ("SQL injection", re.compile(r"('|\")\s*(or|and)\s|union\s+(all\s+)?select|sleep\(\d", re.I)),
    ("Path traversal", re.compile(r"\.\./|\.\.\\|/etc/passwd", re.I)),
    ("XSS", re.compile(r"<script|onerror\s*=|javascript:", re.I)),
    ("Code injection", re.compile(r"\$\{jndi:|<\?php|;\s*(wget|curl|cat|bash)\s", re.I)),
)


def attack_sign(text: str) -> str | None:
    return next((name for name, pattern in ATTACK_SIGNS if pattern.search(text)), None)


async def web(v: Visitor, options: dict[str, str]) -> None:
    """One request per connection, answered and closed."""
    try:
        head = await asyncio.wait_for(v.reader.readuntil(b"\r\n\r\n"), IDLE_S)
    except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, TimeoutError):
        return
    lines = head.decode("latin-1").split("\r\n")
    request = lines[0].split(" ")
    if len(request) != 3 or not request[2].startswith("HTTP/"):
        v.recorder.record(v.ip, "request", detail=head)
        return
    method, target = request[0].upper(), request[1]
    headers = {
        name.strip().lower(): value.strip()
        for name, colon, value in (line.partition(":") for line in lines[1:])
        if colon
    }
    length = headers.get("content-length", "0")
    size = min(int(length), MAX_BODY) if length.isascii() and length.isdigit() else 0
    body = b""
    if size:
        with suppress(asyncio.IncompleteReadError, TimeoutError):
            body = await asyncio.wait_for(v.reader.readexactly(size), IDLE_S)
    text = body.decode("utf-8", "replace")
    try:
        path = urlsplit(target).path or "/"
    except ValueError:
        path = target
    agent = headers.get("user-agent")
    form = parse_qs(text, keep_blank_values=True, max_num_fields=None) if text else {}

    def field(*names: str) -> str | None:
        return next((form[n][0] for n in names if n in form), None)

    username = field("log", "pma_username", "username", "user", "email")
    password = field("pwd", "pma_password", "password", "pass")
    sign = attack_sign(unquote(target) + "\n" + unquote(text.replace("+", " ")))
    detail = f"{method} {target}" + (f"  ({sign})" if sign else "")
    failed = False
    if method == "POST" and (username is not None or password is not None):
        failed = True
        if not await v.login(username=username, password=password, detail=detail, client=agent):
            return
    else:
        v.recorder.record(v.ip, "request", detail=detail, client=agent)
    status, kind, page, extra = pages.respond(path, options, failed)
    data = page.encode()
    await v.send(
        (
            f"HTTP/1.1 {status}\r\nServer: Apache/2.4.58 (Ubuntu)\r\n{extra}"
            f"Content-Type: {kind}\r\nContent-Length: {len(data)}\r\nConnection: close\r\n\r\n"
        ).encode()
        + (b"" if method == "HEAD" else data)
    )


HANDLERS: dict[str, Handler] = {
    "ftp": ftp,
    "telnet": telnet,
    "mysql": mysql,
    "redis": redis,
    "custom": custom,
    "web": web,
}


class TcpListener:
    def __init__(self, type_id: str, options: dict[str, str], recorder: Recorder) -> None:
        self.handler = HANDLERS[type_id]
        self.options = options
        self.recorder = recorder
        self.gate = Gate(recorder)
        self.server: asyncio.Server | None = None
        self.tasks: set[asyncio.Task] = set()

    async def start(self, host: str, port: int) -> int:
        self.server = await asyncio.start_server(self._serve, host, port, limit=MAX_HEAD)
        return self.server.sockets[0].getsockname()[1]

    async def _serve(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = writer.get_extra_info("peername")
        ip = clean_ip(peer[0]) if peer else "unknown"
        if not self.gate.enter(ip):
            writer.close()
            return
        task = asyncio.current_task()
        self.tasks.add(task)
        try:
            async with asyncio.timeout(SESSION_S):
                await self.handler(Visitor(ip, reader, writer, self.recorder), self.options)
        except (OSError, TimeoutError, asyncio.IncompleteReadError):
            pass
        except asyncio.CancelledError:
            pass  # stop() was called; the connection closes below
        finally:
            self.tasks.discard(task)
            self.gate.leave(ip)
            writer.close()

    async def stop(self) -> None:
        if self.server is None:
            return
        self.server.close()
        for task in list(self.tasks):
            task.cancel()
        with suppress(TimeoutError):
            await asyncio.wait_for(self.server.wait_closed(), 5)
        self.server = None
