"""A scripted DNS server on 127.0.0.1 for the email tests (M6-B02).

`FakeDns` answers UDP and TCP (2-byte length framing) on one loopback port from a `zone` of
behaviours keyed by `(name, rtype)`; every query it receives is recorded in `.seen`. It binds
127.0.0.1 only and runs under the shared no-real-network guard (`tests/netguard.py`, R100),
like the clients that talk to it. Live-mode tests point VibeScan at it with the `fake_dns`
fixture (`VIBESCAN_DNS_RESOLVER_FOR_TESTS=127.0.0.1:<port>`).

Replies are built from `dns.message.make_response(query)`, so a query's EDNS is mirrored; the
server never truncates by itself (use `truncate_then_tcp` for that).
"""

from __future__ import annotations

import socket
import threading
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass
from types import TracebackType

import dns.exception
import dns.flags
import dns.message
import dns.name
import dns.rcode
import dns.rdataclass
import dns.rdatatype
import dns.rrset
import pytest

from app.config import get_settings

HOST = "127.0.0.1"
TTL = 300
_BIND_ATTEMPTS = 20
_POLL_S = 0.1
_JOIN_S = 1.0
_MAX_CHAIN = 8
_TXT_CHUNK = 255

# ---- behaviours -------------------------------------------------------------------------------

Value = str | tuple[str, ...]


@dataclass(frozen=True)
class Answer:
    """NOERROR with one RR per value (see `answer`)."""

    values: tuple[Value, ...]


@dataclass(frozen=True)
class NxDomain:
    """NXDOMAIN, no answer."""


@dataclass(frozen=True)
class NoData:
    """NOERROR, no answer."""


@dataclass(frozen=True)
class ServFail:
    """SERVFAIL, no answer."""


@dataclass(frozen=True)
class Refused:
    """REFUSED, no answer."""


@dataclass(frozen=True)
class Drop:
    """Never answers (the query is still recorded)."""


@dataclass(frozen=True)
class TruncateThenTcp:
    """Over UDP: TC set and no answer. Over TCP: the answer."""

    values: tuple[Value, ...]


@dataclass(frozen=True)
class Cname:
    """A CNAME at the name, plus the target's own behaviour from the zone (one answer section)."""

    target: str


@dataclass(frozen=True)
class WrongIdThenAnswer:
    """First the answer with id + 1 (a spoof a careful client ignores), then the right one."""

    values: tuple[Value, ...]


@dataclass(frozen=True)
class Delay:
    """Waits `seconds` (released early when the server exits, then no reply), then `then`."""

    seconds: float
    then: Behaviour


Behaviour = (
    Answer
    | NxDomain
    | NoData
    | ServFail
    | Refused
    | Drop
    | TruncateThenTcp
    | Cname
    | WrongIdThenAnswer
    | Delay
)


def answer(*values: Value) -> Answer:
    """Each value is one RR. TXT: a `str` (split into 255-byte character-strings when longer)
    or a `tuple[str, ...]` (exactly those character-strings). MX: `"<pref> <host>"`. Other
    types: the rdata in zone-file text."""
    return Answer(tuple(values))


def nxdomain() -> NxDomain:
    return NxDomain()


def nodata() -> NoData:
    return NoData()


def servfail() -> ServFail:
    return ServFail()


def refused() -> Refused:
    return Refused()


def drop() -> Drop:
    return Drop()


def truncate_then_tcp(*values: Value) -> TruncateThenTcp:
    return TruncateThenTcp(tuple(values))


def cname(target: str) -> Cname:
    return Cname(target)


def wrong_id_then_answer(*values: Value) -> WrongIdThenAnswer:
    return WrongIdThenAnswer(tuple(values))


def delay(seconds: float, then: Behaviour) -> Delay:
    return Delay(seconds, then)


_NXDOMAIN = NxDomain()


# ---- records ----------------------------------------------------------------------------------


@dataclass(frozen=True)
class Seen:
    """One query as received: `name` lower-case without the trailing dot, `rtype` like "TXT"."""

    transport: str
    name: str
    rtype: str


def _norm_name(name: str) -> str:
    return name.strip().rstrip(".").lower()


def _norm_key(key: tuple[str, str]) -> tuple[str, str]:
    name, rtype = key
    return _norm_name(name), rtype.strip().upper()


def _quote(chunk: bytes) -> str:
    """One TXT character-string in zone-file text: quoted, `"` and `\\` escaped, others \\DDD."""
    out = []
    for byte in chunk:
        if byte in (0x22, 0x5C):
            out.append("\\" + chr(byte))
        elif 0x20 <= byte < 0x7F:
            out.append(chr(byte))
        else:
            out.append(f"\\{byte:03d}")
    return '"' + "".join(out) + '"'


def _txt_text(value: Value) -> str:
    if isinstance(value, tuple):
        parts = [part.encode("utf-8") for part in value]
        if any(len(part) > _TXT_CHUNK for part in parts):
            raise ValueError("a TXT character-string is at most 255 bytes")
    else:
        raw = value.encode("utf-8")
        parts = [raw[i : i + _TXT_CHUNK] for i in range(0, len(raw), _TXT_CHUNK)] or [b""]
    return " ".join(_quote(part) for part in parts)


def _rrset(name: dns.name.Name, rdtype: int, values: tuple[Value, ...]) -> dns.rrset.RRset:
    texts = []
    for value in values:
        if rdtype == dns.rdatatype.TXT:
            texts.append(_txt_text(value))
        elif isinstance(value, str):
            texts.append(value)
        else:
            raise TypeError("only TXT values may be tuples of character-strings")
    return dns.rrset.from_text_list(
        name, TTL, dns.rdataclass.IN, rdtype, texts, origin=dns.name.root, relativize=False
    )


def _wire(message: dns.message.Message) -> bytes:
    """Wire form with RRs in the order the values were given (dnspython shuffles by default)."""
    return message.to_wire(want_shuffle=False)


# ---- the server -------------------------------------------------------------------------------

Send = Callable[[bytes], None]


class FakeDns:
    """UDP + TCP DNS on `127.0.0.1:<port>`; a context manager (start on enter, stop on exit)."""

    def __init__(
        self,
        zone: Mapping[tuple[str, str], Behaviour] | None = None,
        *,
        default: Behaviour = _NXDOMAIN,
    ) -> None:
        self.zone: dict[tuple[str, str], Behaviour] = {
            _norm_key(key): value for key, value in (zone or {}).items()
        }
        self.default = default
        self.seen: list[Seen] = []
        self.on_query: Callable[[Seen, int], None] | None = None
        self.errors: list[BaseException] = []
        self.port = 0
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._udp: socket.socket | None = None
        self._tcp: socket.socket | None = None
        self._threads: list[threading.Thread] = []
        self._conns: list[socket.socket] = []

    @property
    def address(self) -> str:
        return f"{HOST}:{self.port}"

    # -- lifecycle --

    def __enter__(self) -> FakeDns:
        self._bind()
        self._spawn(self._serve_udp, "fake-dns-udp")
        self._spawn(self._serve_tcp, "fake-dns-tcp")
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self._stop.set()
        for thread in self._snapshot_threads():
            thread.join(_JOIN_S)
        with self._lock:
            conns, self._conns = self._conns, []
        for sock in (*conns, self._tcp, self._udp):
            if sock is not None:
                sock.close()
        if exc_type is None and self.errors:
            raise RuntimeError(f"FakeDns handler failed: {self.errors[0]!r}") from self.errors[0]

    def _bind(self) -> None:
        """Bind UDP and TCP on one loopback port.

        TCP goes first: on Windows a port the UDP socket was handed can sit in a TCP
        excluded range (Hyper-V/WSL reservations), and the TCP bind then fails with
        WinError 10013 on every attempt. A TCP-chosen port is free for TCP by
        definition, and a UDP collision on it is rare and retried.
        """
        last: OSError | None = None
        for _ in range(_BIND_ATTEMPTS):
            tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            tcp.bind((HOST, 0))
            port = tcp.getsockname()[1]
            udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                udp.bind((HOST, port))
            except OSError as exc:
                last = exc
                udp.close()
                tcp.close()
                continue
            tcp.listen(16)
            udp.settimeout(_POLL_S)
            tcp.settimeout(_POLL_S)
            self._udp, self._tcp, self.port = udp, tcp, port
            return
        detail = f" (last error: {last!r})" if last else ""
        raise RuntimeError(
            "FakeDns could not bind UDP and TCP on one loopback port" + detail
        ) from last

    def _spawn(self, target: Callable[..., None], name: str, *args: object) -> None:
        thread = threading.Thread(target=target, args=args, name=name, daemon=True)
        with self._lock:
            self._threads = [t for t in self._threads if t.is_alive()]
            self._threads.append(thread)
        thread.start()

    def _snapshot_threads(self) -> Iterator[threading.Thread]:
        # A worker may still spawn a delay thread while we join, so re-read until none is new.
        joined: set[int] = set()
        while True:
            with self._lock:
                pending = [t for t in self._threads if id(t) not in joined]
            if not pending:
                return
            for thread in pending:
                joined.add(id(thread))
                yield thread

    # -- transports --

    def _serve_udp(self) -> None:
        sock = self._udp
        assert sock is not None
        while not self._stop.is_set():
            try:
                data, addr = sock.recvfrom(65535)
            except TimeoutError:
                continue
            except OSError:
                # Windows reports an earlier ICMP port-unreachable on the next recvfrom.
                continue

            def send(wire: bytes, addr: object = addr) -> None:
                try:
                    sock.sendto(wire, addr)
                except OSError:
                    pass

            self._handle(data, "udp", send)

    def _serve_tcp(self) -> None:
        sock = self._tcp
        assert sock is not None
        while not self._stop.is_set():
            try:
                conn, _ = sock.accept()
            except TimeoutError:
                continue
            except OSError:
                continue
            conn.settimeout(_POLL_S)
            with self._lock:
                self._conns.append(conn)
            self._spawn(self._serve_conn, "fake-dns-tcp-conn", conn)

    def _serve_conn(self, conn: socket.socket) -> None:
        send_lock = threading.Lock()

        def send(wire: bytes) -> None:
            with send_lock:
                try:
                    conn.sendall(len(wire).to_bytes(2, "big") + wire)
                except OSError:
                    pass

        while not self._stop.is_set():
            header = self._recv_exact(conn, 2)
            if header is None:
                return
            data = self._recv_exact(conn, int.from_bytes(header, "big"))
            if data is None:
                return
            self._handle(data, "tcp", send)

    def _recv_exact(self, conn: socket.socket, size: int) -> bytes | None:
        buf = b""
        while len(buf) < size:
            if self._stop.is_set():
                return None
            try:
                chunk = conn.recv(size - len(buf))
            except TimeoutError:
                continue
            except OSError:
                return None
            if not chunk:
                return None
            buf += chunk
        return buf

    # -- answering --

    def _handle(self, data: bytes, transport: str, send: Send) -> None:
        try:
            query = dns.message.from_wire(data)
        except dns.exception.DNSException:
            return  # not a DNS message: ignored, not recorded
        if query.flags & dns.flags.QR:
            return  # a response, not a query: dropped, not recorded (no reply can be made)
        if len(query.question) != 1:
            try:
                reply = dns.message.make_response(query)
            except dns.exception.FormError:
                return
            reply.set_rcode(dns.rcode.FORMERR)
            send(_wire(reply))
            return
        question = query.question[0]
        name = "" if question.name == dns.name.root else _norm_name(question.name.to_text())
        seen = Seen(transport, name, dns.rdatatype.to_text(question.rdtype))
        with self._lock:
            self.seen.append(seen)
            number = len(self.seen)
        try:
            hook = self.on_query
            if hook is not None:
                hook(seen, number)
            self._respond(query, self._lookup(seen.name, seen.rtype), transport, send)
        except Exception as exc:  # a broken zone value or hook: SERVFAIL now, raised on exit
            self.errors.append(exc)
            try:
                reply = dns.message.make_response(query)
            except dns.exception.FormError:
                return  # the UDP thread must survive whatever arrived
            reply.set_rcode(dns.rcode.SERVFAIL)
            send(_wire(reply))

    def _lookup(self, name: str, rtype: str) -> Behaviour:
        zone = self.zone
        key = (name, rtype)
        if key in zone:
            return zone[key]
        for other, behaviour in list(zone.items()):  # keys a test added un-normalised
            if _norm_key(other) == key:
                return behaviour
        return self.default

    def _respond(
        self, query: dns.message.Message, behaviour: Behaviour, transport: str, send: Send
    ) -> None:
        if isinstance(behaviour, Drop):
            return
        if isinstance(behaviour, Delay):
            self._spawn(self._delayed, "fake-dns-delay", query, behaviour, transport, send)
            return
        reply = dns.message.make_response(query)
        if isinstance(behaviour, TruncateThenTcp) and transport == "udp":
            reply.flags |= dns.flags.TC
            send(_wire(reply))
            return
        question = query.question[0]
        records, rcode = self._resolve(question.name, question.rdtype, behaviour, set())
        reply.answer.extend(records)
        reply.set_rcode(rcode)
        if isinstance(behaviour, WrongIdThenAnswer):
            right = _wire(reply)
            reply.id = (reply.id + 1) & 0xFFFF
            send(_wire(reply))
            send(right)
            return
        send(_wire(reply))

    def _delayed(
        self, query: dns.message.Message, behaviour: Delay, transport: str, send: Send
    ) -> None:
        if self._stop.wait(behaviour.seconds):
            return  # released by exit: no reply
        try:
            self._respond(query, behaviour.then, transport, send)
        except Exception as exc:
            self.errors.append(exc)

    def _resolve(
        self, name: dns.name.Name, rdtype: int, behaviour: Behaviour, visited: set[str]
    ) -> tuple[list[dns.rrset.RRset], int]:
        """The answer records and rcode for `behaviour` at `name` (a CNAME chain is followed)."""
        if isinstance(behaviour, Answer | TruncateThenTcp | WrongIdThenAnswer):
            return [_rrset(name, rdtype, behaviour.values)], dns.rcode.NOERROR
        if isinstance(behaviour, NxDomain):
            return [], dns.rcode.NXDOMAIN
        if isinstance(behaviour, ServFail):
            return [], dns.rcode.SERVFAIL
        if isinstance(behaviour, Refused):
            return [], dns.rcode.REFUSED
        if isinstance(behaviour, Delay):  # only reached as a CNAME target: its eventual answer
            return self._resolve(name, rdtype, behaviour.then, visited)
        if isinstance(behaviour, Cname):
            target = dns.name.from_text(_norm_name(behaviour.target), origin=dns.name.root)
            chain = [
                dns.rrset.from_text_list(
                    name, TTL, dns.rdataclass.IN, dns.rdatatype.CNAME, [target.to_text()]
                )
            ]
            visited.add(_norm_name(name.to_text()))
            target_key = _norm_name(target.to_text())
            if rdtype == dns.rdatatype.CNAME or target_key in visited or len(visited) > _MAX_CHAIN:
                return chain, dns.rcode.NOERROR
            follow = self._lookup(target_key, dns.rdatatype.to_text(rdtype))
            records, rcode = self._resolve(target, rdtype, follow, visited)
            return chain + records, rcode
        return [], dns.rcode.NOERROR  # NoData, or Drop met as a CNAME target


def closed_udp_port() -> int:
    """A 127.0.0.1 UDP port that was bound and closed again (nothing listens on it)."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.bind((HOST, 0))
        return sock.getsockname()[1]
    finally:
        sock.close()


@pytest.fixture
def fake_dns(tmp_data_dir, monkeypatch: pytest.MonkeyPatch) -> Iterator[FakeDns]:
    """A started FakeDns that Settings point at. Request it before `settings`/`app`/`client`."""
    with FakeDns() as fake:
        monkeypatch.setenv("VIBESCAN_DNS_RESOLVER_FOR_TESTS", fake.address)
        get_settings.cache_clear()
        yield fake
    get_settings.cache_clear()
