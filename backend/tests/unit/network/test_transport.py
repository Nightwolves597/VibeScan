import asyncio
import dataclasses
import itertools
import re
import socket
import ssl
import threading

import pytest

from app import netpolicy
from app.jobs.cancel import CancelToken
from app.netpolicy import NETWORK_CAPS, EgressDenied
from app.network import transport
from app.network.transport import EgressLedger, TargetUnresolved, open_transport
from tests.conftest import RealNetworkBlocked
from tests.fakes.netbox import ScriptedService, silent
from tests.fakes.tls_certs import server_context
from tests.network_helpers import RecordingSink, make_plan, transport_for


async def hold(t, port, s=0.2):
    async with t.connect("127.0.0.1", port, purpose="connect"):
        await asyncio.sleep(s)


@pytest.mark.parametrize(("scope", "peak"), [("loopback", 8), ("private", 8), ("public", 4)])
async def test_concurrency_never_exceeds_the_scope_cap(netbox, scope, peak):
    fake = netbox.add(silent(), plan_port=22)
    async with open_transport(
        "t1", scope=scope, ports=[("127.0.0.1", fake.port)], cancel=CancelToken()
    ) as t:
        await asyncio.gather(*(hold(t, fake.port) for _ in range(20)))
    assert fake.peak_concurrent == peak


async def test_public_connections_are_spaced_by_50_ms(netbox):
    fake = netbox.add(silent(), plan_port=22)
    async with open_transport(
        "t1", scope="public", ports=[("127.0.0.1", fake.port)], cancel=CancelToken()
    ) as t:
        await asyncio.gather(*(hold(t, fake.port, 0.0) for _ in range(6)))
    starts = sorted(c.opened_at for c in fake.conns)
    assert min(b - a for a, b in itertools.pairwise(starts)) >= 0.045


async def test_an_address_outside_the_plan_is_denied_logged_and_never_dialled(netbox):
    fake = netbox.add(silent(), plan_port=22)
    async with open_transport(
        "t1", scope="loopback", ports=[("127.0.0.1", fake.port)], cancel=CancelToken()
    ) as t:
        for ip, port in (("127.0.0.2", fake.port), ("127.0.0.1", fake.port + 1)):
            with pytest.raises(EgressDenied) as exc:
                async with t.connect(ip, port, purpose="connect"):
                    pass
            assert exc.value.code == "not_allowed"
    assert fake.conns == [] and t.ledger.totals.denied == 2
    assert all(r.level == "warn" and "→ denied" in r.message for r in t.ledger.records)


async def test_the_connection_cap_raises_cap_reached(netbox):
    fake = netbox.add(silent(), plan_port=22)
    caps = dataclasses.replace(NETWORK_CAPS["loopback"], max_connections=3)
    async with open_transport(
        "t1", scope="loopback", ports=[("127.0.0.1", fake.port)], cancel=CancelToken(), caps=caps
    ) as t:
        for _ in range(3):
            await hold(t, fake.port, 0.0)
        with pytest.raises(EgressDenied) as exc:
            await hold(t, fake.port, 0.0)
    assert exc.value.code == "cap_reached" and netbox.wait_conns(fake, 3) == 3


@pytest.mark.parametrize("how", ["cancel", "kill_all"])
async def test_cancel_and_kill_close_open_streams_within_one_poll(netbox, how):
    fake = netbox.add(silent(), plan_port=22)
    token = CancelToken()
    async with open_transport(
        "t1", scope="loopback", ports=[("127.0.0.1", fake.port)], cancel=token
    ) as t:

        async def reader():
            async with t.connect("127.0.0.1", fake.port, purpose="banner") as st:
                return await st.read_upto(1024, timeout=10)

        tasks = [asyncio.create_task(reader()) for _ in range(3)]
        await asyncio.sleep(0.2)
        if how == "cancel":
            token.set()
        else:
            assert await asyncio.to_thread(netpolicy.kill_all, "disabled", kind="network") == 1
        await asyncio.wait_for(asyncio.gather(*tasks, return_exceptions=True), timeout=0.6)
        await asyncio.sleep(0.1)
        assert fake.open_now == 0
        with pytest.raises(EgressDenied) as exc:
            t.check()
    assert exc.value.code == ("cancelled" if how == "cancel" else "killed")


async def test_one_egress_row_per_connection_and_batched_flushes(netbox, monkeypatch):
    # A closed-port connect takes ~2 s on Windows (SYN retries), longer than the default
    # FLUSH_S, which would split the rows over two batches. Raise the seam for this test.
    monkeypatch.setattr(transport, "FLUSH_S", 10.0)
    fake = netbox.add(silent(), plan_port=22)
    closed = netbox.closed_port()
    sink = RecordingSink()
    ports = [("127.0.0.1", fake.port), ("127.0.0.1", closed)]
    async with open_transport(
        "t1", scope="loopback", ports=ports, cancel=CancelToken(), sink=sink
    ) as t:
        t.ledger.phase = "net_ports"
        await hold(t, fake.port, 0.0)
        with pytest.raises(OSError):
            await hold(t, closed, 0.0)
    rows = [r for b in sink.batches for r in b]
    assert re.fullmatch(rf"tcp 127\.0\.0\.1:{fake.port} → open \(\d+ ms\)", rows[0].message)
    assert re.fullmatch(
        rf"tcp 127\.0\.0\.1:{closed} → (refused|timeout)( \(\d+ ms\))?", rows[1].message
    )
    assert {r.phase for r in rows} == {"net_ports"} and len(sink.batches) == 1
    assert (t.ledger.totals.rows, t.ledger.totals.connections) == (2, 2)


async def test_resolve_reads_the_table_and_logs_one_row(resolver):
    resolver["nas.local"] = ["192.168.1.20"]
    async with open_transport("t1", scope="private", ports=[], cancel=CancelToken()) as t:
        assert await t.resolve("nas.local") == ["192.168.1.20"]
        with pytest.raises(TargetUnresolved):
            await t.resolve("ghost.lan")
    assert t.ledger.records[0].message.startswith("resolve nas.local → ok (")
    assert t.ledger.records[0].message.endswith(" · 192.168.1.20")
    assert t.ledger.totals.dns_lookups == 2


async def test_the_loopback_guard_stops_a_planned_non_loopback_address():
    async with open_transport(
        "t1", scope="private", ports=[("10.0.0.5", 22)], cancel=CancelToken()
    ) as t:
        with pytest.raises(RealNetworkBlocked):
            async with t.connect("10.0.0.5", 22, purpose="connect"):
                pass


async def test_two_api_time_sessions_with_an_empty_scan_id_coexist():
    first, second = CancelToken(), CancelToken()
    async with (
        open_transport("", scope="private", ports=[], cancel=first) as a,
        open_transport("", scope="private", ports=[], cancel=second) as b,
    ):
        assert len(netpolicy.live_sessions()) == 2
        first.set()
        await asyncio.sleep(0.35)  # one watcher poll
        with pytest.raises(EgressDenied) as exc:
            a.check()
        assert exc.value.code == "cancelled"
        b.check()
        assert len(netpolicy.live_sessions()) == 2
    assert netpolicy.live_sessions() == []


# ---- beyond the brief: streams, TLS, ledger and helpers ---------------------------------------


def echo() -> ScriptedService:
    return ScriptedService(
        "echo", banner=b"HELLO\r\n", replies={b"PING\r\n": b"+PONG\r\n"}, closers=[b"PING\r\n"]
    )


async def test_stream_reads_writes_and_feeds_the_byte_totals(netbox):
    fake = netbox.add(echo(), plan_port=6379)
    async with open_transport(
        "t1", scope="loopback", ports=[("127.0.0.1", fake.port)], cancel=CancelToken()
    ) as t:
        async with t.connect("127.0.0.1", fake.port, purpose="banner") as st:
            assert (st.ip, st.port, st.tls) == ("127.0.0.1", fake.port, False)
            assert st.ssl_object is None and st.peer_der is None
            assert await st.read_upto(1024, timeout=0.3) == b"HELLO\r\n"
            await st.write(b"PING\r\n")
            assert await st.read_upto(1024, timeout=2.0) == b"+PONG\r\n"  # then EOF
            assert await st.read(10, timeout=1.0) == b""
    assert fake.violations == []
    assert (t.ledger.totals.bytes_in, t.ledger.totals.bytes_out) == (14, 6)


async def test_read_times_out_and_read_upto_returns_what_it_has(netbox):
    fake = netbox.add(silent(), plan_port=22)
    async with open_transport(
        "t1", scope="loopback", ports=[("127.0.0.1", fake.port)], cancel=CancelToken()
    ) as t:
        async with t.connect("127.0.0.1", fake.port, purpose="banner") as st:
            with pytest.raises(TimeoutError):
                await st.read(10, timeout=0.05)
            assert await st.read_upto(10, timeout=0.05) == b""


async def test_read_upto_stops_at_the_cap(netbox):
    fake = netbox.add(ScriptedService("big", banner=b"x" * 5000), plan_port=21)
    async with open_transport(
        "t1", scope="loopback", ports=[("127.0.0.1", fake.port)], cancel=CancelToken()
    ) as t:
        async with t.connect("127.0.0.1", fake.port, purpose="banner") as st:
            assert await st.read_upto(1024, timeout=2.0) == b"x" * 1024
    assert t.ledger.totals.bytes_in == 1024


async def test_a_tls_stream_exposes_the_peer_and_counts_the_handshake(netbox, pki):
    fake = netbox.add(silent(), plan_port=443, tls=server_context(pki.valid))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    async with open_transport(
        "t1", scope="loopback", ports=[("127.0.0.1", fake.port)], cancel=CancelToken()
    ) as t:
        async with t.connect(
            "127.0.0.1", fake.port, purpose="tls", proto="tls", ssl_ctx=ctx, count_tls=True
        ) as st:
            assert st.tls and st.ssl_object is not None
            assert st.peer_der == pki.valid.der
        assert t.remaining("tls") == NETWORK_CAPS["loopback"].max_tls - 1
    assert t.ledger.totals.handshakes == 1
    assert re.fullmatch(
        rf"tls 127\.0\.0\.1:{fake.port} → open \(\d+ ms\)", t.ledger.records[0].message
    )


async def test_a_failed_handshake_is_logged_as_tls_error(netbox, pki):
    fake = netbox.add(silent(), plan_port=443, tls=server_context(pki.valid))
    ctx = ssl.create_default_context(cadata=pki.ca_pem.decode())  # wrong name: verify fails
    async with open_transport(
        "t1", scope="loopback", ports=[("127.0.0.1", fake.port)], cancel=CancelToken()
    ) as t:
        with pytest.raises(ssl.SSLError):
            async with t.connect(
                "127.0.0.1",
                fake.port,
                purpose="tls",
                proto="tls",
                ssl_ctx=ctx,
                server_hostname="not-the-name.test",
            ):
                pass
    assert "→ tls_error" in t.ledger.records[0].message
    assert t.ledger.totals.connections == 1


async def test_kill_closes_a_tls_stream_promptly(netbox, pki):
    fake = netbox.add(silent(), plan_port=443, tls=server_context(pki.valid))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    async with open_transport(
        "t1", scope="loopback", ports=[("127.0.0.1", fake.port)], cancel=CancelToken()
    ) as t:

        async def reader():
            async with t.connect("127.0.0.1", fake.port, purpose="tls", ssl_ctx=ctx) as st:
                return await st.read_upto(1024, timeout=10)

        task = asyncio.create_task(reader())
        await asyncio.sleep(0.2)
        assert await asyncio.to_thread(netpolicy.kill_all, "disabled") == 1
        await asyncio.wait_for(task, timeout=0.6)
        await asyncio.sleep(0.1)
        assert fake.open_now == 0


@pytest.fixture
def stubborn_tls(pki):
    """A TLS peer on 127.0.0.1 that completes the handshake, then never reads (no close_notify)."""
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    ctx = server_context(pki.valid)
    release = threading.Event()

    def serve():
        conn, _ = srv.accept()
        with ctx.wrap_socket(conn, server_side=True):
            release.wait(10)

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    yield srv.getsockname()[1]
    release.set()
    thread.join(5)
    srv.close()


async def test_kill_aborts_a_tls_stream_whose_peer_never_answers_close_notify(stubborn_tls):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    async with open_transport(
        "t1", scope="loopback", ports=[("127.0.0.1", stubborn_tls)], cancel=CancelToken()
    ) as t:

        async def reader():
            async with t.connect("127.0.0.1", stubborn_tls, purpose="tls", ssl_ctx=ctx) as st:
                return await st.read_upto(1024, timeout=10)

        task = asyncio.create_task(reader())
        await asyncio.sleep(0.2)
        assert await asyncio.to_thread(netpolicy.kill_all, "disabled") == 1
        assert await asyncio.wait_for(task, timeout=0.6) == b""


async def test_a_connect_timeout_is_logged_and_raised(netbox, monkeypatch):
    fake = netbox.add(silent(), plan_port=22)
    real = transport.OPEN_CONNECTION

    async def slow(*args, **kwargs):
        await asyncio.sleep(5)
        return await real(*args, **kwargs)

    monkeypatch.setattr(transport, "OPEN_CONNECTION", slow)
    async with open_transport(
        "t1", scope="loopback", ports=[("127.0.0.1", fake.port)], cancel=CancelToken()
    ) as t:
        with pytest.raises(TimeoutError):
            async with t.connect("127.0.0.1", fake.port, purpose="connect", timeout=0.05):
                pass
    assert re.fullmatch(
        rf"tcp 127\.0\.0\.1:{fake.port} → timeout \(\d+ ms\)", t.ledger.records[0].message
    )


async def test_cancel_during_a_hanging_connect_raises_egress_denied(netbox, monkeypatch):
    fake = netbox.add(silent(), plan_port=22)
    started = asyncio.Event()

    async def hang(*args, **kwargs):
        started.set()
        await asyncio.sleep(30)

    monkeypatch.setattr(transport, "OPEN_CONNECTION", hang)
    token = CancelToken()
    async with open_transport(
        "t1", scope="loopback", ports=[("127.0.0.1", fake.port)], cancel=token
    ) as t:

        async def dial():
            async with t.connect("127.0.0.1", fake.port, purpose="connect", timeout=30):
                pass

        task = asyncio.create_task(dial())
        await started.wait()
        token.set()
        with pytest.raises(EgressDenied) as exc:
            await asyncio.wait_for(task, timeout=0.6)
    assert exc.value.code == "cancelled"
    assert (
        t.ledger.records[-1].level == "warn"
        and "→ closed_by_policy" in t.ledger.records[-1].message
    )
    assert t.ledger.totals.rows == t.ledger.totals.connections == 1


async def test_log_false_writes_no_row_for_a_successful_connect(netbox):
    fake = netbox.add(silent(), plan_port=80)
    closed = netbox.closed_port()
    ports = [("127.0.0.1", fake.port), ("127.0.0.1", closed)]
    async with open_transport("t1", scope="loopback", ports=ports, cancel=CancelToken()) as t:
        async with t.connect("127.0.0.1", fake.port, purpose="http", log=False):
            pass
        with pytest.raises(OSError):
            async with t.connect("127.0.0.1", closed, purpose="http", log=False):
                pass
    assert len(t.ledger.records) == 1 and f":{closed} → " in t.ledger.records[0].message
    assert t.ledger.totals.connections == 2


async def test_a_session_that_has_ended_dials_nothing(netbox):
    fake = netbox.add(silent(), plan_port=22)
    token = CancelToken()
    token.set()
    async with open_transport(
        "t1", scope="loopback", ports=[("127.0.0.1", fake.port)], cancel=token
    ) as t:
        with pytest.raises(EgressDenied) as exc:
            async with t.connect("127.0.0.1", fake.port, purpose="connect"):
                pass
    assert exc.value.code == "cancelled" and fake.conns == [] and t.ledger.records == []


async def test_http_slot_bounds_requests_in_flight_per_ip():
    async with open_transport("t1", scope="public", ports=[], cancel=CancelToken()) as t:
        assert t.http_slot("10.0.0.5") is t.http_slot("10.0.0.5")
        assert t.http_slot("10.0.0.5") is not t.http_slot("10.0.0.6")
        inside = peak = 0

        async def request():
            nonlocal inside, peak
            async with t.http_slot("10.0.0.5"):
                inside += 1
                peak = max(peak, inside)
                await asyncio.sleep(0.01)
                inside -= 1

        await asyncio.gather(*(request() for _ in range(5)))
    assert peak == NETWORK_CAPS["public"].max_http_in_flight == 1


async def test_resolve_failures_and_timeouts_log_an_error_row(resolver, monkeypatch):
    async with open_transport("t1", scope="private", ports=[], cancel=CancelToken()) as t:
        with pytest.raises(TargetUnresolved):
            await t.resolve("ghost.lan")
        resolver["empty.lan"] = []
        with pytest.raises(TargetUnresolved):
            await t.resolve("empty.lan")

        def slow(host):
            import time

            time.sleep(0.3)
            return ["10.0.0.5"]

        monkeypatch.setattr(transport, "RESOLVER", slow)
        with pytest.raises(TargetUnresolved):
            await t.resolve("slow.lan", timeout=0.05)
    assert [r.message.split(" (")[0] for r in t.ledger.records] == [
        "resolve ghost.lan → error",
        "resolve empty.lan → error",
        "resolve slow.lan → error",
    ]
    assert t.ledger.totals.dns_lookups == t.ledger.totals.rows == 3


def test_the_system_resolver_keeps_unique_addresses_in_order(monkeypatch):
    def fake_getaddrinfo(host, port, *, type):
        assert (host, port, type) == ("nas.local", None, transport.socket.SOCK_STREAM)
        return [
            (2, 1, 6, "", ("192.168.1.20", 0)),
            (30, 1, 6, "", ("fe80::1", 0, 0, 0)),
            (2, 1, 6, "", ("192.168.1.20", 0)),
        ]

    monkeypatch.setattr(transport.socket, "getaddrinfo", fake_getaddrinfo)
    assert transport._system_resolve("nas.local") == ["192.168.1.20", "fe80::1"]


async def test_the_ledger_flushes_every_interval_and_once_on_exit(monkeypatch):
    monkeypatch.setattr(transport, "FLUSH_S", 0.05)
    sink = RecordingSink()
    async with EgressLedger(sink, phase="net_ports") as ledger:
        ledger.add("127.0.0.1", 22, "tcp", outcome="open", ms=1)
        await asyncio.sleep(0.15)
        assert len(sink.batches) == 1
        ledger.add("127.0.0.1", 23, "tcp", outcome="refused")
        ledger.add("127.0.0.1", 24, "tcp", outcome="denied")
    assert [len(b) for b in sink.batches] == [1, 2]
    assert ledger.totals.as_dict() == {
        "rows": 3,
        "connections": 0,
        "handshakes": 0,
        "http_requests": 0,
        "dns_lookups": 0,
        "bytes_out": 0,
        "bytes_in": 0,
        "denied": 1,
    }
    assert [r.level for r in ledger.records] == ["info", "info", "warn"]


async def test_a_ledger_without_a_sink_only_records():
    async with EgressLedger(None) as ledger:
        ledger.add("nas.local", None, "resolve", outcome="ok", ms=2, detail="192.168.1.20")
        await ledger.flush()
    assert [(r.phase, r.message) for r in ledger.records] == [
        ("queued", "resolve nas.local → ok (2 ms) · 192.168.1.20")
    ]


async def test_a_failing_sink_keeps_the_rows_for_the_next_flush(monkeypatch):
    monkeypatch.setattr(transport, "FLUSH_S", 0.05)
    calls = []

    def sink(rows):
        calls.append(len(rows))
        if len(calls) == 1:
            raise RuntimeError("database is locked")
        return len(rows)

    async with EgressLedger(sink) as ledger:
        ledger.add("127.0.0.1", 22, "tcp", outcome="open", ms=1)
        await asyncio.sleep(0.08)
        ledger.add("127.0.0.1", 23, "tcp", outcome="open", ms=1)
    assert calls[0] == 1 and sum(calls[1:]) == 2


def test_make_plan_maps_slots_and_custom_ports_onto_loopback():
    plan = make_plan({22: 50001, 6379: 50002}, custom={4444: 50003}, host="box.localhost")
    assert [(p.spec.port, p.ip, p.real_port, p.spec.custom) for p in plan.ports] == [
        (22, "127.0.0.1", 50001, False),
        (6379, "127.0.0.1", 50002, False),
        (4444, "127.0.0.1", 50003, True),
    ]
    assert (plan.scan_id, plan.scope, plan.host, plan.ips) == (
        "t1",
        "loopback",
        "box.localhost",
        ("127.0.0.1",),
    )
    assert plan.caps == NETWORK_CAPS["loopback"]


async def test_transport_for_allows_exactly_the_planned_ports(netbox):
    fake = netbox.add(silent(), plan_port=22)
    plan = make_plan({22: fake.port})
    sink = RecordingSink()
    async with transport_for(plan, sink=sink) as t:
        await hold(t, fake.port, 0.0)
        with pytest.raises(EgressDenied):
            await hold(t, fake.port + 1, 0.0)
    assert t.scope == "loopback" and t.caps == plan.caps
    assert [r.message.split(" →")[0] for b in sink.batches for r in b] == [
        f"tcp 127.0.0.1:{fake.port}",
        f"tcp 127.0.0.1:{fake.port + 1}",
    ]
