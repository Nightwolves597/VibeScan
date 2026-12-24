import asyncio
import socket
import threading
import time

import pytest

from app.network.conversations import run_services
from app.network.observations import PhaseResult
from app.network.tcp_scan import new_obs, run_ports
from tests.fakes import netbox as fk
from tests.network_helpers import make_plan, transport_for

CASES = [  # (factory, plan port, bytes VibeScan must send, facts expected)
    (fk.ssh, 22, b"", {"product": "OpenSSH", "version": "9.6"}),
    (fk.ftp, 21, b"FEAT\r\nQUIT\r\n", {"auth_tls": False}),
    (fk.smtp, 25, b"EHLO vibescan.invalid\r\nQUIT\r\n", {"starttls": False, "auth_clear": True}),
    (fk.pop3, 110, b"CAPA\r\nQUIT\r\n", {"stls": False}),
    (fk.imap, 143, b"a1 CAPABILITY\r\na2 LOGOUT\r\n", {"starttls": False}),
    (fk.postgres, 5432, bytes.fromhex("0000000804d2162f"), {"pg_ssl": "N"}),
    (fk.redis, 6379, b"PING\r\n", {"redis": "pong"}),
    (lambda: fk.redis(auth=True), 6379, b"PING\r\n", {"redis": "noauth"}),
    (fk.memcached, 11211, b"version\r\n", {"memcached_version": "1.6.21"}),
    (fk.telnet, 23, b"", {"telnet": True}),
    (fk.mysql, 3306, b"", {"version": "8.0.36", "mysql_ssl": False}),
]


async def scan(box, slots, **kw):
    plan = make_plan(slots, **kw)
    obs = new_obs(plan)
    async with transport_for(plan) as t:
        await run_ports(t, plan, obs)
        result = await run_services(t, plan, obs)
    return obs.targets["127.0.0.1"], result


@pytest.mark.parametrize(("factory", "port", "sent", "facts"), CASES)
async def test_each_service_gets_exactly_its_bytes_and_yields_its_facts(
    netbox, factory, port, sent, facts
):
    fake = netbox.add(factory(), plan_port=port)
    target, result = await scan(netbox, netbox.slots())
    p = target.ports[port]
    got = {**p.facts, "product": p.product, "version": p.version}
    assert {k: got[k] for k in facts} == facts
    assert fake.received_all == sent and fake.violations == [] and result.status == "ran"
    assert "net_services" in p.probed


async def test_silent_speaks_first_port_times_out_and_closes(netbox):
    quiet = netbox.add(fk.silent(), plan_port=22)
    netbox.add(fk.redis(), plan_port=6379)
    started = time.monotonic()
    target, _ = await scan(netbox, netbox.slots())
    assert time.monotonic() - started < 3.5
    p = target.ports[22]
    assert (p.state, p.product, p.banner, p.facts) == ("open", None, None, {"silent": True})
    assert target.ports[6379].facts["redis"] == "pong"
    await asyncio.sleep(0.1)
    assert quiet.received_all == b"" and quiet.open_now == 0


async def test_never_send_custom_port_gets_one_connect_and_nothing_else(netbox):
    printer = netbox.add(fk.silent(), plan_port=9100)
    await scan(netbox, {}, custom={9100: printer.port})
    assert netbox.wait_conns(printer, 1) == 1 and printer.received_all == b""


async def test_banners_off_skips_the_phase(netbox):
    netbox.add(fk.ssh(), plan_port=22)
    from app.network.observations import Probes

    _, result = await scan(netbox, netbox.slots(), probes=Probes(banners=False))
    assert (result.status, result.reason) == ("skipped", "probe_off")


async def test_exchange_waits_for_the_expected_greeting(netbox):
    stranger = netbox.add(fk.ssh(), plan_port=21)  # SSH answering on the FTP port
    target, _ = await scan(netbox, netbox.slots())
    p = target.ports[21]
    assert stranger.received_all == b"" and stranger.violations == []
    assert (p.service, p.product, "auth_tls" in p.facts) == ("ftp", "OpenSSH", False)


@pytest.mark.parametrize(
    ("port", "fact", "banner"),
    [
        (21, "auth_tls", b"hello there\r\n"),
        (21, "auth_tls", b"\x00\x01binary\n"),
        (25, "starttls", b"hello there\r\n"),
        (25, "starttls", b"554 no service\r\n"),
        (110, "stls", b"hello there\r\n"),
        (143, "starttls", b"hello there\r\n"),
    ],
)
async def test_unrecognised_greeting_gets_no_exchange(netbox, port, fact, banner):
    stranger = netbox.add(fk.ScriptedService("stranger", banner=banner), plan_port=port)
    target, _ = await scan(netbox, netbox.slots())
    p = target.ports[port]
    assert stranger.received_all == b"" and stranger.violations == []
    assert fact not in p.facts and p.banner is not None


async def test_custom_port_gets_a_passive_read_only(netbox):
    custom = fk.ssh()
    netbox.add(custom, plan_port=22)
    target, result = await scan(netbox, {}, custom={2222: custom.port})
    p = target.ports[2222]
    assert (p.service, p.product, p.version) == ("ssh", "OpenSSH", "9.6")
    assert custom.received_all == b"" and result.status == "ran"


async def test_silent_custom_port_is_marked_silent(netbox):
    quiet = netbox.add(fk.silent(), plan_port=22)
    target, _ = await scan(netbox, {}, custom={7000: quiet.port})
    assert target.ports[7000].facts == {"silent": True} and quiet.received_all == b""


async def test_tls_greeting_is_read_inside_tls_without_counting_a_tls_check(netbox, pki):
    imaps = fk.ScriptedService("imaps", banner=b"* OK fake\r\n")
    netbox.add(imaps, plan_port=993, tls=fk.server_context(pki.self_signed))
    plan = make_plan(netbox.slots())
    obs = new_obs(plan)
    async with transport_for(plan) as t:
        await run_ports(t, plan, obs)
        await run_services(t, plan, obs)
        assert t.ledger.totals.handshakes == 0 and t.remaining("tls") == plan.caps.max_tls
    p = obs.targets["127.0.0.1"].ports[993]
    assert (p.service, p.banner) == ("imaps", "* OK fake") and imaps.received_all == b""


async def test_starttls_and_auth_mechanisms_are_read_from_ehlo(netbox):
    netbox.add(
        fk.ScriptedService(
            "smtp",
            banner=b"220-mail.test ESMTP Postfix\r\n220 hello\r\n",
            replies={
                b"EHLO vibescan.invalid\r\n": b"250-mail.test\r\n250-STARTTLS\r\n"
                b"250-AUTH=CRAM-MD5\r\n250 AUTH PLAIN CRAM-MD5\r\n",
                b"QUIT\r\n": b"221 Bye\r\n",
            },
            closers=(b"QUIT\r\n",),
        ),
        plan_port=587,
    )
    target, _ = await scan(netbox, netbox.slots())
    p = target.ports[587]
    assert (p.product, p.facts["starttls"], p.facts["auth_clear"]) == ("Postfix", True, True)
    assert p.facts["auth_mechs"] == ["CRAM-MD5", "PLAIN"]


async def test_imap_logindisabled_and_reset_after_goodbye(netbox):
    class ResetAfterLogout(fk.ScriptedService):
        async def handle(self, wire):
            await super().handle(wire)
            raise ConnectionResetError  # the box aborts the socket instead of closing it

    imap = ResetAfterLogout(
        "imap",
        banner=b"* OK ready\r\n",
        replies={
            b"a1 CAPABILITY\r\n": b"* CAPABILITY IMAP4rev1 STARTTLS LOGINDISABLED\r\na1 OK\r\n",
            b"a2 LOGOUT\r\n": b"* BYE\r\n",
        },
        closers=(b"a2 LOGOUT\r\n",),
    )
    netbox.add(imap, plan_port=143)
    started = time.monotonic()
    target, result = await scan(netbox, netbox.slots())
    assert time.monotonic() - started < 1.5  # the aborted reply ended the read
    assert target.ports[143].facts == {"starttls": True, "logindisabled": True}
    assert result.status == "ran" and imap.received_all == b"a1 CAPABILITY\r\na2 LOGOUT\r\n"


@pytest.mark.parametrize(
    ("reply", "fact"),
    [(b"-DENIED Redis is running in protected mode\r\n", "denied"), (b"-ERR unknown\r\n", "other")],
)
async def test_redis_other_answers(netbox, reply, fact):
    netbox.add(fk.ScriptedService("redis", replies={b"PING\r\n": reply}), plan_port=6379)
    target, _ = await scan(netbox, netbox.slots())
    assert target.ports[6379].facts == {"redis": fact}


async def test_ports_without_a_services_step_get_no_connection(netbox):
    web = netbox.add(fk.http_app(), plan_port=8080)
    mongo = netbox.add(fk.silent(), plan_port=27017)
    target, result = await scan(netbox, netbox.slots())
    counts = (netbox.wait_conns(web, 1), netbox.wait_conns(mongo, 1))
    assert counts == (1, 1)  # the ports phase's connect only
    assert result == PhaseResult("ran", None, 0, 0)
    assert all("net_services" not in p.probed for p in target.ports.values())


def test_wait_conns_waits_out_an_accept_the_box_loop_has_not_run_yet(netbox):
    """I6: a connect-only client closes while the box loop is busy (held 300 ms on a gate).

    The kernel completes the handshake, but `conns` only grows when the box loop runs its
    accept callback, so a bare `len(conns)` read right after the client's close sees 0.
    """
    quiet = netbox.add(fk.silent(), plan_port=22)
    entered, gate = threading.Event(), threading.Event()

    def busy() -> None:
        entered.set()
        gate.wait(2.0)

    netbox._loop.call_soon_threadsafe(busy)
    release = threading.Timer(0.3, gate.set)
    try:
        assert entered.wait(2.0)
        socket.create_connection((fk.HOST, quiet.port), timeout=2).close()
        assert quiet.conns == []  # the race the bare assert lost under -X dev
        release.start()
        started = time.monotonic()
        assert netbox.wait_conns(quiet, 1) == 1
        assert time.monotonic() - started < 2.0
    finally:
        gate.set()
        release.cancel()


def test_wait_conns_gives_up_after_its_timeout_with_the_count_it_saw(netbox):
    quiet = netbox.add(fk.silent(), plan_port=22)
    socket.create_connection((fk.HOST, quiet.port), timeout=2).close()
    started = time.monotonic()
    assert netbox.wait_conns(quiet, 2, timeout_s=0.2) == 1  # one connect, never a second
    assert 0.2 <= time.monotonic() - started < 2.0
