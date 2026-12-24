"""The one shared no-real-network guard (contract R88, R100).

The autouse `no_real_network` fixture in `tests/conftest.py` calls `install(monkeypatch)`.
Sockets, name lookups, the asyncio loops' connect/datagram/sock_* paths (on Windows the
Proactor loop connects through `ConnectEx` and never calls `socket.socket.connect`) and every
importable lane opener in `LANE_OPENERS` reach only this machine. M5 and M6 reuse this guard
and define none of their own; a test failing with `RealNetworkBlocked` is a defect in the
code, never a reason to widen the guard.
"""

from __future__ import annotations

import asyncio.base_events
import asyncio.proactor_events
import asyncio.selector_events
import functools
import importlib
import inspect
import ipaddress
import socket
from collections.abc import Callable
from typing import Any

import pytest


class RealNetworkBlocked(AssertionError):
    """A test tried to reach a host other than this machine (contract R88)."""


LANE_OPENERS: tuple[tuple[str, str], ...] = (("app.network.transport", "OPEN_CONNECTION"),)

_LOOPBACK_V4 = ipaddress.ip_network("127.0.0.0/8")


def allowed_host(host: object) -> bool:
    """True for 127.0.0.0/8, ::1, localhost and *.localhost; None (a `sock=` call) is allowed."""
    if host is None:
        return True
    if isinstance(host, bytes):
        host = host.decode("ascii", "replace")
    if not isinstance(host, str):
        return False
    name = host.lower().rstrip(".")
    if name == "localhost" or name.endswith(".localhost"):
        return True
    try:
        ip = ipaddress.ip_address(name.strip("[]"))
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            return ip.ipv4_mapped in _LOOPBACK_V4
        return ip.is_loopback
    return ip in _LOOPBACK_V4


def _blocked(name: str, host: object) -> RealNetworkBlocked:
    return RealNetworkBlocked(f"{name} to {host!r} is not allowed in tests")


def _check(name: str, host: object) -> None:
    if not allowed_host(host):
        raise _blocked(name, host)


def _host_of(address: object) -> object:
    """The host part of a socket address: `address[0]` for a tuple, the value otherwise."""
    if isinstance(address, tuple):
        return address[0] if address else None
    return address


def _is_unix(sock: object) -> bool:
    af_unix = getattr(socket, "AF_UNIX", None)
    return af_unix is not None and getattr(sock, "family", None) == af_unix


def guard_callable(fn: Callable, *, name: str) -> Callable:
    """Wrap `fn` (sync or async) so a first positional argument or `host=` off this machine raises."""

    def host_of(args: tuple, kwargs: dict) -> object:
        return args[0] if args else kwargs.get("host")

    if inspect.iscoroutinefunction(fn):

        @functools.wraps(fn)
        async def guarded_async(*args: Any, **kwargs: Any) -> Any:
            _check(name, host_of(args, kwargs))
            return await fn(*args, **kwargs)

        return guarded_async

    @functools.wraps(fn)
    def guarded(*args: Any, **kwargs: Any) -> Any:
        _check(name, host_of(args, kwargs))
        return fn(*args, **kwargs)

    return guarded


def _guard_sockets(monkeypatch: pytest.MonkeyPatch) -> None:
    real = socket.socket
    connect, connect_ex, sendto = real.connect, real.connect_ex, real.sendto
    sendmsg = getattr(real, "sendmsg", None)  # not on Windows

    def check(sock: socket.socket, address: object, call: str) -> None:
        if not _is_unix(sock):
            _check(f"socket.{call}", _host_of(address))

    def guarded_connect(self, address):
        check(self, address, "connect")
        return connect(self, address)

    def guarded_connect_ex(self, address):
        check(self, address, "connect_ex")
        return connect_ex(self, address)

    def guarded_sendto(self, data, *args):
        if args:  # (address) or (flags, address); none lets the real call raise TypeError
            check(self, args[-1], "sendto")
        return sendto(self, data, *args)

    def guarded_sendmsg(self, buffers, *args):
        if len(args) >= 3:  # (ancdata, flags, address): an unconnected send
            check(self, args[2], "sendmsg")
        return sendmsg(self, buffers, *args)

    monkeypatch.setattr(real, "connect", guarded_connect)
    monkeypatch.setattr(real, "connect_ex", guarded_connect_ex)
    monkeypatch.setattr(real, "sendto", guarded_sendto)
    if sendmsg is not None:
        monkeypatch.setattr(real, "sendmsg", guarded_sendmsg)


def _name_is_local(host: object) -> bool:
    if host is None:
        return True  # the passive / loopback lookup
    if isinstance(host, bytes):
        host = host.decode("ascii", "replace")
    if not isinstance(host, str):
        return False
    name = host.lower().rstrip(".")
    if name == "localhost" or name.endswith(".localhost"):
        return True
    try:
        ipaddress.ip_address(name)
    except ValueError:
        return False
    return True  # an IP literal needs no lookup; connect is the check


def _guard_lookups(monkeypatch: pytest.MonkeyPatch) -> None:
    getaddrinfo = socket.getaddrinfo

    def guarded_getaddrinfo(host, *args, **kwargs):
        if not _name_is_local(host):
            raise RealNetworkBlocked(f"test tried to resolve {host!r}")
        return getaddrinfo(host, *args, **kwargs)

    monkeypatch.setattr(socket, "getaddrinfo", guarded_getaddrinfo)


def _guard_loops(monkeypatch: pytest.MonkeyPatch) -> None:
    base = asyncio.base_events.BaseEventLoop

    create_connection = base.create_connection

    async def guarded_create_connection(self, protocol_factory, *args, **kwargs):
        host = args[0] if args else kwargs.get("host")
        _check("loop.create_connection", host)
        return await create_connection(self, protocol_factory, *args, **kwargs)

    create_datagram_endpoint = base.create_datagram_endpoint

    async def guarded_create_datagram_endpoint(self, protocol_factory, *args, **kwargs):
        remote_addr = args[1] if len(args) > 1 else kwargs.get("remote_addr")
        af_unix = getattr(socket, "AF_UNIX", None)
        if not (af_unix is not None and kwargs.get("family") == af_unix):
            _check("loop.create_datagram_endpoint", _host_of(remote_addr))
        return await create_datagram_endpoint(self, protocol_factory, *args, **kwargs)

    monkeypatch.setattr(base, "create_connection", guarded_create_connection)
    monkeypatch.setattr(base, "create_datagram_endpoint", guarded_create_datagram_endpoint)

    for cls in (
        asyncio.selector_events.BaseSelectorEventLoop,
        asyncio.proactor_events.BaseProactorEventLoop,
    ):
        _guard_sock_methods(monkeypatch, cls)


def _guard_sock_methods(monkeypatch: pytest.MonkeyPatch, cls: type) -> None:
    sock_connect = cls.__dict__.get("sock_connect")
    if sock_connect is not None:

        async def guarded_sock_connect(self, sock, address, _real=sock_connect):
            if not _is_unix(sock):
                _check("loop.sock_connect", _host_of(address))
            return await _real(self, sock, address)

        monkeypatch.setattr(cls, "sock_connect", guarded_sock_connect)

    sock_sendto = cls.__dict__.get("sock_sendto")
    if sock_sendto is not None:

        async def guarded_sock_sendto(self, sock, data, address, _real=sock_sendto):
            if not _is_unix(sock):
                _check("loop.sock_sendto", _host_of(address))
            return await _real(self, sock, data, address)

        monkeypatch.setattr(cls, "sock_sendto", guarded_sock_sendto)


def _importable(module_name: str) -> object | None:
    try:
        return importlib.import_module(module_name)
    except ModuleNotFoundError as exc:
        missing = exc.name or ""
        if missing and (module_name == missing or module_name.startswith(missing + ".")):
            return None  # the lane (or its package) is not in this build
        raise


def _guard_lane_openers(monkeypatch: pytest.MonkeyPatch) -> None:
    for module_name, attr in LANE_OPENERS:
        module = _importable(module_name)
        if module is None:
            continue
        fn = getattr(module, attr, None)
        if fn is None:
            continue
        name = f"{module_name}.{attr}"
        monkeypatch.setattr(module, attr, guard_callable(fn, name=name))


def install(monkeypatch: pytest.MonkeyPatch) -> None:
    """Install every patch through `monkeypatch`, so each is undone after the test."""
    _guard_sockets(monkeypatch)
    _guard_lookups(monkeypatch)
    _guard_loops(monkeypatch)
    _guard_lane_openers(monkeypatch)
