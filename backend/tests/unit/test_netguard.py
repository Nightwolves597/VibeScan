"""The autouse no_real_network guard (contract R88, R100) blocks everything but loopback."""

import asyncio
import socket
import sys
import types

import pytest

from tests import netguard
from tests.netguard import RealNetworkBlocked


def test_a_non_loopback_connect_is_blocked():
    # create_connection only closes its socket on OSError; RealNetworkBlocked is
    # not one, so hold the socket ourselves to avoid a ResourceWarning.
    with socket.socket() as sock, pytest.raises(RealNetworkBlocked):
        sock.settimeout(0.1)
        sock.connect(("192.0.2.1", 80))


def test_a_non_loopback_name_lookup_is_blocked_but_loopback_works():
    with pytest.raises(RealNetworkBlocked):
        socket.getaddrinfo("example.com", 80)
    assert socket.getaddrinfo("localhost", 80)
    assert socket.getaddrinfo("127.0.0.1", 80)


def test_udp_to_the_internet_is_blocked_and_loopback_is_not():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as u:
        with pytest.raises(RealNetworkBlocked):
            u.sendto(b"x", ("192.0.2.1", 53))
        u.sendto(b"x", ("127.0.0.1", 9))  # loopback: allowed (nothing listens)


def test_connect_ex_to_the_internet_is_blocked():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as t:
        with pytest.raises(RealNetworkBlocked):
            t.connect_ex(("192.0.2.1", 80))


def test_the_guard_is_an_assertion_error():
    assert issubclass(RealNetworkBlocked, AssertionError)


@pytest.mark.skipif(not hasattr(socket.socket, "sendmsg"), reason="no sendmsg on this platform")
def test_sendmsg_to_the_internet_is_blocked():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as u:
        with pytest.raises(RealNetworkBlocked):
            u.sendmsg([b"x"], [], 0, ("192.0.2.1", 53))
        u.sendmsg([b"x"], [], 0, ("127.0.0.1", 9))


async def test_asyncio_open_connection_to_the_internet_is_blocked():
    with pytest.raises(RealNetworkBlocked):
        await asyncio.open_connection("192.0.2.1", 80)


async def test_a_datagram_endpoint_to_the_internet_is_blocked():
    loop = asyncio.get_running_loop()
    with pytest.raises(RealNetworkBlocked):
        await loop.create_datagram_endpoint(asyncio.DatagramProtocol, remote_addr=("192.0.2.1", 53))


async def test_sock_connect_and_sock_sendto_to_the_internet_are_blocked():
    loop = asyncio.get_running_loop()
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.setblocking(False)
        with pytest.raises(RealNetworkBlocked):
            await loop.sock_connect(s, ("192.0.2.1", 80))
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as u:
        u.setblocking(False)
        with pytest.raises(RealNetworkBlocked):
            await loop.sock_sendto(u, b"x", ("192.0.2.1", 53))


async def test_loopback_still_connects():
    served = asyncio.Event()

    async def handler(reader, writer):
        writer.close()
        await writer.wait_closed()
        served.set()

    server = await asyncio.start_server(handler, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    # Wait for the server side to finish, so its transport is closed before the
    # loop goes away. Otherwise the accepted transport is collected later, during
    # another test, and asyncio raises "'NoneType' object is not iterable" from
    # Server._wakeup as an unraisable warning.
    await asyncio.wait_for(served.wait(), 5)
    writer.close()
    await writer.wait_closed()
    server.close()
    await server.wait_closed()


def test_lane_openers_are_wrapped_when_importable(monkeypatch):
    module, calls = types.ModuleType("vs_pl2_transport"), []

    async def opener(host, port, **kw):
        calls.append(host)

    module.OPEN_CONNECTION = opener
    monkeypatch.setitem(sys.modules, "vs_pl2_transport", module)
    monkeypatch.setattr(
        netguard,
        "LANE_OPENERS",
        (("vs_pl2_transport", "OPEN_CONNECTION"), ("vs_pl2_absent", "OPEN_CONNECTION")),
    )
    netguard.install(monkeypatch)
    with pytest.raises(RealNetworkBlocked):
        asyncio.run(module.OPEN_CONNECTION("192.0.2.1", 80))
    asyncio.run(module.OPEN_CONNECTION("127.0.0.1", 80))
    assert calls == ["127.0.0.1"]
