"""The email extra of `scripts/smoke_test.py`: its UDP+TCP sink and its registration (R91)."""

import importlib.util
import socket
import time
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[4] / "scripts" / "smoke_test.py"


@pytest.fixture
def smoke():
    spec = importlib.util.spec_from_file_location("smoke_test", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_udp_sink_counts_datagrams_and_connections(smoke):
    with smoke.UdpSink() as sink:
        host, port = sink.address.split(":")
        assert host == "127.0.0.1"
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as u:
            u.sendto(b"x", (host, int(port)))
        socket.create_connection((host, int(port)), timeout=1).close()
        deadline = time.monotonic() + 2
        while (sink.datagrams, sink.connections) != (1, 1) and time.monotonic() < deadline:
            time.sleep(0.02)
    assert (sink.datagrams, sink.connections) == (1, 1)


def test_the_email_smoke_is_registered_with_its_sink(smoke):
    entry = smoke.EXTRA_SMOKES["email"]
    assert (entry.run, entry.sink) == (smoke.run_email_smoke, smoke.UdpSink)
    assert entry.env == smoke.DNS_RESOLVER_ENV
    assert smoke.DNS_RESOLVER_ENV == "VIBESCAN_DNS_RESOLVER_FOR_TESTS"
