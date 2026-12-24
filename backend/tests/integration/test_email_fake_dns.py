# ruff: noqa: F811  (the fake_dns fixture imported from tests.fakes.dns_server is a parameter)
"""FakeDns: a scripted UDP + TCP DNS server on 127.0.0.1 (M6-B02).

Every query here goes to loopback only, under the shared no-real-network guard (R100).
"""

import socket
import time

import dns.exception
import dns.flags
import dns.message
import dns.query
import dns.rcode
import dns.rdatatype
import pytest

from tests.fakes.dns_server import (
    FakeDns,
    Seen,
    answer,
    closed_udp_port,
    cname,
    delay,
    drop,
    fake_dns,  # noqa: F401
    nodata,
    nxdomain,
    refused,
    servfail,
    truncate_then_tcp,
    wrong_id_then_answer,
)


def ask(fake, name, rtype="TXT", *, tcp=False, timeout=1.0):
    q = dns.message.make_query(name, rtype)
    send = dns.query.tcp if tcp else dns.query.udp
    return send(q, "127.0.0.1", timeout=timeout, port=fake.port)


def strings(resp):
    return [
        b"".join(rd.strings).decode()
        for rrset in resp.answer
        for rd in rrset
        if rrset.rdtype == dns.rdatatype.TXT
    ]


def test_answers_txt_and_records_every_query():
    zone = {("shop.dev", "TXT"): answer("v=spf1 -all", ("v=DMARC1; p=rej", "ect"))}
    with FakeDns(zone) as fake:
        r = ask(fake, "Shop.Dev.")
    assert r.rcode() == dns.rcode.NOERROR
    assert strings(r) == ["v=spf1 -all", "v=DMARC1; p=reject"]
    assert fake.seen == [Seen("udp", "shop.dev", "TXT")]


def test_tuple_values_keep_their_character_strings():
    with FakeDns({("shop.dev", "TXT"): answer(("v=DMARC1; p=rej", "ect"))}) as fake:
        rd = next(iter(ask(fake, "shop.dev").answer[0]))
    assert rd.strings == (b"v=DMARC1; p=rej", b"ect")


def test_quotes_and_backslashes_survive_the_round_trip():
    value = 'say "hi" \\ there'
    with FakeDns({("q.shop.dev", "TXT"): answer(value)}) as fake:
        assert strings(ask(fake, "q.shop.dev")) == [value]


def test_long_txt_values_are_split_into_character_strings():
    with FakeDns({("k.shop.dev", "TXT"): answer("p=" + "A" * 400)}) as fake:
        rd = next(iter(ask(fake, "k.shop.dev").answer[0]))
    assert [len(s) for s in rd.strings] == [255, 147]


@pytest.mark.parametrize(
    "behaviour,rcode,count",
    [
        (nxdomain(), dns.rcode.NXDOMAIN, 0),
        (nodata(), dns.rcode.NOERROR, 0),
        (servfail(), dns.rcode.SERVFAIL, 0),
        (refused(), dns.rcode.REFUSED, 0),
    ],
)
def test_negative_answers(behaviour, rcode, count):
    with FakeDns({("x.shop.dev", "TXT"): behaviour}) as fake:
        r = ask(fake, "x.shop.dev")
    assert r.rcode() == rcode and len(r.answer) == count


def test_unknown_names_default_to_nxdomain_and_mx_answers():
    with FakeDns({("shop.dev", "MX"): answer("10 mx1.shop.dev.")}) as fake:
        assert ask(fake, "nope.shop.dev").rcode() == dns.rcode.NXDOMAIN
        mx = next(iter(ask(fake, "shop.dev", "MX").answer[0]))
    assert (mx.preference, mx.exchange.to_text()) == (10, "mx1.shop.dev.")


def test_the_default_behaviour_and_the_zone_are_configurable():
    with FakeDns(default=servfail()) as fake:
        assert ask(fake, "any.shop.dev").rcode() == dns.rcode.SERVFAIL
        fake.zone[("any.shop.dev", "TXT")] = answer("late")
        assert strings(ask(fake, "any.shop.dev")) == ["late"]
    assert fake.address == f"127.0.0.1:{fake.port}"


def test_truncate_then_tcp():
    with FakeDns({("big.shop.dev", "TXT"): truncate_then_tcp("v=spf1 -all")}) as fake:
        udp = ask(fake, "big.shop.dev")
        tcp = ask(fake, "big.shop.dev", tcp=True)
    assert udp.flags & dns.flags.TC and not udp.answer
    assert strings(tcp) == ["v=spf1 -all"]
    assert [s.transport for s in fake.seen] == ["udp", "tcp"]


def test_drop_and_delay():
    zone = {
        ("slow.shop.dev", "TXT"): drop(),
        ("late.shop.dev", "TXT"): delay(0.3, answer("ok")),
    }
    with FakeDns(zone) as fake:
        with pytest.raises(dns.exception.Timeout):
            ask(fake, "slow.shop.dev", timeout=0.2)
        t = time.monotonic()
        assert strings(ask(fake, "late.shop.dev")) == ["ok"]
        assert time.monotonic() - t >= 0.29


def test_exit_releases_pending_drops_and_delays_promptly():
    zone = {
        ("slow.shop.dev", "TXT"): drop(),
        ("late.shop.dev", "TXT"): delay(30.0, answer("ok")),
    }
    fake = FakeDns(zone).__enter__()
    with pytest.raises(dns.exception.Timeout):
        ask(fake, "slow.shop.dev", timeout=0.2)
    with pytest.raises(dns.exception.Timeout):
        ask(fake, "late.shop.dev", timeout=0.2)
    t = time.monotonic()
    fake.__exit__(None, None, None)
    assert time.monotonic() - t < 1.5


def test_a_delay_does_not_block_other_queries():
    zone = {
        ("late.shop.dev", "TXT"): delay(2.0, answer("ok")),
        ("now.shop.dev", "TXT"): answer("now"),
    }
    with FakeDns(zone) as fake:
        with pytest.raises(dns.exception.Timeout):
            ask(fake, "late.shop.dev", timeout=0.1)
        t = time.monotonic()
        assert strings(ask(fake, "now.shop.dev")) == ["now"]
        assert time.monotonic() - t < 1.0


def test_wrong_id_reply_is_ignored_by_a_careful_client():
    # dnspython skips a reply whose id does not match only with ignore_errors=True;
    # ignore_unexpected alone covers replies from another address.
    with FakeDns({("x.shop.dev", "TXT"): wrong_id_then_answer("v=spf1 -all")}) as fake:
        q = dns.message.make_query("x.shop.dev", "TXT")
        r = dns.query.udp(
            q, "127.0.0.1", timeout=1.0, port=fake.port, ignore_unexpected=True, ignore_errors=True
        )
    assert strings(r) == ["v=spf1 -all"]


def test_the_wrong_id_reply_comes_first():
    with FakeDns({("x.shop.dev", "TXT"): wrong_id_then_answer("v=spf1 -all")}) as fake:
        q = dns.message.make_query("x.shop.dev", "TXT")
        with pytest.raises(dns.query.BadResponse):
            dns.query.udp(q, "127.0.0.1", timeout=1.0, port=fake.port)


def test_cname_answers_carry_the_chain():
    zone = {
        ("s1._domainkey.shop.dev", "TXT"): cname("s1.dkim.vendor.dev"),
        ("s1.dkim.vendor.dev", "TXT"): answer("v=DKIM1; p="),
    }
    with FakeDns(zone) as fake:
        r = ask(fake, "s1._domainkey.shop.dev")
    assert [rr.rdtype for rr in r.answer] == [dns.rdatatype.CNAME, dns.rdatatype.TXT]
    assert r.answer[0].name.to_text() == "s1._domainkey.shop.dev."
    assert next(iter(r.answer[0])).target.to_text() == "s1.dkim.vendor.dev."
    assert strings(r) == ["v=DKIM1; p="]


def test_on_query_sees_the_packet_number_and_the_fixture_sets_the_env(fake_dns, settings):
    numbers = []
    fake_dns.on_query = lambda seen, n: numbers.append((seen.name, n))
    ask(fake_dns, "a.shop.dev")
    ask(fake_dns, "b.shop.dev")
    assert numbers == [("a.shop.dev", 1), ("b.shop.dev", 2)]
    assert settings.dns_resolver_for_tests == fake_dns.address


def test_closed_port_has_no_listener():
    q = dns.message.make_query("x.shop.dev", "TXT")
    # On Windows a send to a closed loopback port may raise ConnectionResetError instead.
    with pytest.raises((dns.exception.Timeout, ConnectionResetError)):
        dns.query.udp(q, "127.0.0.1", timeout=0.2, port=closed_udp_port())


def test_a_datagram_off_loopback_is_blocked_by_the_shared_guard():
    from tests.netguard import RealNetworkBlocked

    q = dns.message.make_query("x.shop.dev", "TXT")
    with pytest.raises(RealNetworkBlocked):
        dns.query.udp(q, "192.0.2.1", timeout=0.2, port=53)


@pytest.mark.parametrize("questions", [1, 0])
def test_a_packet_with_the_qr_bit_is_dropped_and_the_server_keeps_answering(questions):
    stray = dns.message.make_response(dns.message.make_query("shop.dev", "TXT"))
    if questions == 0:
        stray.question = []
    with FakeDns({("shop.dev", "TXT"): answer("v=spf1 -all")}) as fake:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.sendto(stray.to_wire(), ("127.0.0.1", fake.port))
        assert strings(ask(fake, "shop.dev")) == ["v=spf1 -all"]
        assert fake.seen == [Seen("udp", "shop.dev", "TXT")]
    assert fake.errors == []  # and __exit__ did not raise
