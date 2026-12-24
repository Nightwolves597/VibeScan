"""The live resolver: capped dnspython wire queries inside a netpolicy egress session (M6-B08).

Every query goes to FakeDns on 127.0.0.1 only, under the shared no-real-network guard (R100);
`discover_resolvers()` is only called with a stubbed `dns.resolver.Resolver` or the test
resolver setting.
"""

import asyncio
import asyncio.base_events
import threading
import time
from dataclasses import replace

import dns.message
import dns.rdatatype
import dns.rrset
import pytest
from sqlalchemy import select

from app import netpolicy
from app.db.models import ScanEvent
from app.db.settings_store import write_settings
from app.email import live
from app.email.evaluate import evaluate_domain
from app.email.live import NoResolver, OptIn, Resolver, discover_resolvers, run_live
from app.email.model import Observations
from app.email.selectors import COMMON_SELECTORS, PROVIDER_SELECTORS, selector_order
from app.jobs.cancel import CancelToken, ScanCancelled
from app.jobs.events import ScanEvents
from tests.fakes.dns_server import (
    FakeDns,
    answer,
    closed_udp_port,
    cname,
    delay,
    drop,
    servfail,
    truncate_then_tcp,
    wrong_id_then_answer,
)
from tests.seed import seed_scan
from tests.unit.email.vectors import KEYS


@pytest.fixture(autouse=True)
def fast_caps(monkeypatch):
    monkeypatch.setattr(
        netpolicy,
        "EMAIL_CAPS",
        replace(netpolicy.EMAIL_CAPS, query_timeout_s=0.2, name_lifetime_s=0.6, tcp_timeout_s=0.5),
    )
    monkeypatch.setattr(live, "random_label", lambda: "0123456789abcdef")


def caps(monkeypatch, **changes):
    monkeypatch.setattr(netpolicy, "EMAIL_CAPS", replace(netpolicy.EMAIL_CAPS, **changes))


KEY = f"v=DKIM1; p={KEYS['rsa2048_spki']}"
ZONE = {
    ("shop.dev", "TXT"): answer("v=spf1 include:_spf.mail.dev -all", "google-site-verification=x"),
    ("_dmarc.shop.dev", "TXT"): answer("v=DMARC1; p=reject; rua=mailto:d@reports.dev"),
    ("shop.dev", "MX"): answer("10 mx1.shop.dev."),
    ("_spf.mail.dev", "TXT"): answer("v=spf1 ip4:192.0.2.0/24 -all"),
    ("s1._domainkey.shop.dev", "TXT"): answer(KEY),
    ("s2._domainkey.shop.dev", "TXT"): answer(KEY),
    ("shop.dev._report._dmarc.reports.dev", "TXT"): answer("v=DMARC1"),
}


async def go(
    fake,
    sf,
    domains=("shop.dev",),
    *,
    cancel=None,
    opt_in=lambda: True,
    selectors=None,
    resolvers=None,
):
    sid = seed_scan(sf, None, kind="email", status="running", target={"label": "Email · shop.dev"})
    res = await run_live(
        list(domains),
        resolvers=resolvers or [Resolver("127.0.0.1", fake.port)],
        events=ScanEvents(sf, sid),
        scan_id=sid,
        cancel=cancel or CancelToken(),
        opt_in=opt_in,
        selectors=selectors or {},
        header_selectors={},
        providers=(),
    )
    with sf() as s:
        rows = s.scalars(
            select(ScanEvent).where(ScanEvent.scan_id == sid).order_by(ScanEvent.id)
        ).all()
    return res, [e for e in rows if e.type == "egress"], [e for e in rows if e.type is None]


def obs_of(res, type_, name):
    return next(r for r in res.records if r.type == type_ and r.name == name)


def outcome(event):
    return event.message.split(" → ")[1].split(" ")[0]


async def test_the_full_plan_for_one_domain(session_factory):
    with FakeDns(dict(ZONE)) as fake:
        res, egress, plain = await go(fake, session_factory)
    names = [(s.rtype, s.name) for s in fake.seen]
    steps = [
        set(names[0:3]),
        set(names[3:4]),
        set(names[4:5]),
        set(names[5:13]),
        set(names[13:16]),
        set(names[16:]),
    ]
    assert steps == [
        {("TXT", "shop.dev"), ("TXT", "_dmarc.shop.dev"), ("MX", "shop.dev")},
        {("TXT", "_spf.mail.dev")},
        {("TXT", "0123456789abcdef._domainkey.shop.dev")},
        {("TXT", f"{s}._domainkey.shop.dev") for s in COMMON_SELECTORS[:8]},
        {
            ("TXT", "_mta-sts.shop.dev"),
            ("TXT", "_smtp._tls.shop.dev"),
            ("TXT", "default._bimi.shop.dev"),
        },
        {("TXT", "shop.dev._report._dmarc.reports.dev")},
    ]
    assert len(egress) == len(fake.seen) == 17
    assert all(e.file == f"127.0.0.1:{fake.port}" for e in egress)
    assert any(
        e.message.startswith(f"udp 127.0.0.1:{fake.port} → ok (")
        and e.message.endswith("· TXT _dmarc.shop.dev: 1 record")
        for e in egress
    )
    assert obs_of(res, "spf", "shop.dev").values == ("v=spf1 include:_spf.mail.dev -all",)
    assert obs_of(res, "mx", "shop.dev").values == ("10 mx1.shop.dev",)
    assert obs_of(res, "dkim", "s1._domainkey.shop.dev").selector == "s1"
    assert obs_of(res, "spf", "shop.dev").query["resolver"] == f"127.0.0.1:{fake.port}"
    assert res.selectors_tried == {"shop.dev": 8} and res.wildcard == {"shop.dev": False}
    assert not res.capped and res.stopped is None and res.denied == 0 and res.refused == []
    assert plain[-1].message.startswith(f"Looked up 17 DNS names via 127.0.0.1:{fake.port} in ")
    diag = res.diagnostic([Resolver("127.0.0.1", fake.port)])
    assert diag["resolvers"] == [f"127.0.0.1:{fake.port}"] and len(diag["queries"]) == 17
    assert set(diag["queries"][0]) == {
        "qname",
        "qtype",
        "transport",
        "resolver",
        "rcode",
        "answers",
        "ms",
        "outcome",
    }
    block = res.dns_block([Resolver("127.0.0.1", fake.port)])
    assert (block["queries"], block["capped"]) == (17, False)
    result = evaluate_domain("shop.dev", Observations(res.records), mode="live", selectors_tried=8)
    assert result.reason is None


async def test_a_timeout_on_one_name_fails_only_that_record(session_factory):
    with FakeDns({**ZONE, ("shop.dev", "MX"): drop()}) as fake:
        res, egress, _ = await go(fake, session_factory)
    mx = obs_of(res, "mx", "shop.dev")
    assert (mx.state, mx.note) == ("lookup_failed", "timed out")
    assert [outcome(e) for e in egress if "MX shop.dev" in e.message] == ["timeout", "timeout"]
    assert obs_of(res, "dmarc", "_dmarc.shop.dev").state == "found"
    result = evaluate_domain("shop.dev", Observations(res.records), mode="live", selectors_tried=8)
    assert result.reason == "dns_incomplete" and "mx.missing" not in [i.rule for i in result.issues]


async def test_multi_string_txt_answer_is_joined(session_factory):
    split = answer(("v=DMARC1; p=rej", "ect; rua=mailto:d@shop.dev"))
    with FakeDns({**ZONE, ("_dmarc.shop.dev", "TXT"): split}) as fake:
        res, _, _ = await go(fake, session_factory)
    assert obs_of(res, "dmarc", "_dmarc.shop.dev").values == (
        "v=DMARC1; p=reject; rua=mailto:d@shop.dev",
    )


async def test_cancel_during_a_slow_answer_stops_within_a_second(session_factory):
    token = CancelToken()
    with FakeDns({("shop.dev", "TXT"): delay(5, answer("v=spf1 -all"))}) as fake:
        asyncio.get_running_loop().call_later(0.2, token.set)
        t = time.monotonic()
        with pytest.raises(ScanCancelled):
            await go(fake, session_factory, cancel=token)
    assert time.monotonic() - t < 1.2


async def test_a_cancel_closes_a_query_in_flight(session_factory, monkeypatch):
    caps(monkeypatch, query_timeout_s=3.0, name_lifetime_s=8.0)
    token = CancelToken()
    with FakeDns({("shop.dev", "TXT"): delay(5, answer("v=spf1 -all"))}) as fake:
        asyncio.get_running_loop().call_later(0.2, token.set)
        t = time.monotonic()
        with pytest.raises(ScanCancelled):
            await go(fake, session_factory, cancel=token)
    assert time.monotonic() - t < 1.2


async def test_switching_the_opt_in_off_stops_further_lookups(session_factory):
    allowed = [True]
    with FakeDns(dict(ZONE)) as fake:
        fake.on_query = lambda seen, n: allowed.__setitem__(0, n < 2)
        res, egress, plain = await go(fake, session_factory, opt_in=lambda: allowed[0])
    assert res.stopped == "opt_in_off" and len(fake.seen) <= 4 and len(egress) == len(fake.seen)
    assert any(
        e.level == "warn"
        and e.message
        == f"Live DNS lookups were turned off in Settings; stopped after {len(fake.seen)} lookups"
        for e in plain
    )
    assert (
        obs_of(res, "mta_sts", "_mta-sts.shop.dev").note
        == "not looked up: live lookups were turned off"
    )


def chain(n):
    zone = {("shop.dev", "TXT"): answer("v=spf1 include:c0.mail.dev -all")}
    for i in range(n):
        zone[(f"c{i}.mail.dev", "TXT")] = answer(f"v=spf1 include:c{i + 1}.mail.dev -all")
    return zone


async def test_spf_chain_stops_at_depth_ten(session_factory):
    with FakeDns(chain(12)) as fake:
        res, _, _ = await go(fake, session_factory)
    spf_names = [s.name for s in fake.seen if s.name.endswith(".mail.dev")]
    assert spf_names == [f"c{i}.mail.dev" for i in range(10)]
    assert obs_of(res, "spf", "c10.mail.dev").note == "not looked up: limit reached"


async def test_an_include_loop_is_queried_once(session_factory):
    zone = {
        ("shop.dev", "TXT"): answer("v=spf1 include:a.mail.dev -all"),
        ("a.mail.dev", "TXT"): answer("v=spf1 include:b.mail.dev -all"),
        ("b.mail.dev", "TXT"): answer("v=spf1 include:a.mail.dev -all"),
    }
    with FakeDns(zone) as fake:
        await go(fake, session_factory)
    names = [s.name for s in fake.seen]
    assert names.count("a.mail.dev") == 1 and names.count("b.mail.dev") == 1


async def test_a_redirect_back_to_the_apex_is_not_queried_again(session_factory):
    zone = {
        ("shop.dev", "TXT"): answer("v=spf1 redirect=_spf.shop.dev"),
        ("_spf.shop.dev", "TXT"): answer("v=spf1 redirect=shop.dev"),
    }
    with FakeDns(zone) as fake:
        res, _, _ = await go(fake, session_factory)
    assert [s.name for s in fake.seen if s.rtype == "TXT"].count("shop.dev") == 1
    result = evaluate_domain("shop.dev", Observations(res.records), mode="live")
    assert "spf.include_loop" in [i.rule for i in result.issues]


async def test_void_include_targets_are_missing(session_factory):
    apex = "v=spf1 include:v1.mail.dev include:v2.mail.dev include:v3.mail.dev -all"
    with FakeDns({("shop.dev", "TXT"): answer(apex)}) as fake:
        res, _, _ = await go(fake, session_factory)
    voids = [r for r in res.records if r.type == "spf" and r.name != "shop.dev"]
    assert [(r.name, r.state) for r in voids] == [
        ("v1.mail.dev", "missing"),
        ("v2.mail.dev", "missing"),
        ("v3.mail.dev", "missing"),
    ]
    result = evaluate_domain("shop.dev", Observations(res.records), mode="live")
    assert "spf.void_lookups" in [i.rule for i in result.issues]


async def test_truncated_udp_is_retried_over_tcp(session_factory):
    zone = {**ZONE, ("shop.dev", "TXT"): truncate_then_tcp("v=spf1 -all")}
    with FakeDns(zone) as fake:
        res, egress, _ = await go(fake, session_factory)
    apex = [s for s in fake.seen if (s.name, s.rtype) == ("shop.dev", "TXT")]
    assert [s.transport for s in apex] == ["udp", "tcp"]
    rows = [e for e in egress if e.message.endswith("TXT shop.dev: answer cut, retrying over TCP")]
    assert len(rows) == 1 and outcome(rows[0]) == "truncated" and rows[0].level == "info"
    tcp = [e for e in egress if e.message.startswith("tcp ")]
    assert (
        len(tcp) == 1
        and outcome(tcp[0]) == "ok"
        and tcp[0].message.endswith("TXT shop.dev: 1 record")
    )
    assert egress.index(rows[0]) < egress.index(tcp[0])
    assert obs_of(res, "spf", "shop.dev").state == "found"


async def test_servfail_is_lookup_failed_never_missing(session_factory):
    with FakeDns({**ZONE, ("_dmarc.shop.dev", "TXT"): servfail()}) as fake:
        res, egress, _ = await go(fake, session_factory)
    dmarc = obs_of(res, "dmarc", "_dmarc.shop.dev")
    assert (dmarc.state, dmarc.note) == ("lookup_failed", "SERVFAIL")
    rows = [e for e in egress if "TXT _dmarc.shop.dev" in e.message]
    assert len(rows) == 1 and rows[0].level == "warn" and outcome(rows[0]) == "servfail"


async def test_a_reply_with_the_wrong_id_is_ignored(session_factory):
    zone = {**ZONE, ("shop.dev", "TXT"): wrong_id_then_answer("v=spf1 -all")}
    with FakeDns(zone) as fake:
        res, _, _ = await go(fake, session_factory)
    assert obs_of(res, "spf", "shop.dev").state == "found"
    assert obs_of(res, "spf", "shop.dev").values == ("v=spf1 -all",)


async def test_a_cname_records_the_final_owner(session_factory):
    zone = {
        **ZONE,
        ("s1._domainkey.shop.dev", "TXT"): cname("s1.dkim.vendor.dev"),
        ("s1.dkim.vendor.dev", "TXT"): answer(KEY),
    }
    with FakeDns(zone) as fake:
        res, _, _ = await go(fake, session_factory)
    rec = obs_of(res, "dkim", "s1._domainkey.shop.dev")
    assert (rec.state, rec.note, rec.values) == ("found", "via CNAME to s1.dkim.vendor.dev", (KEY,))


async def test_a_wildcard_zone_is_not_guessed(session_factory):
    zone = {
        **ZONE,
        ("0123456789abcdef._domainkey.shop.dev", "TXT"): answer("v=DKIM1; p="),
        ("s9._domainkey.shop.dev", "TXT"): answer(KEY),
    }
    with FakeDns(zone) as fake:
        res, _, _ = await go(fake, session_factory, selectors={"shop.dev": ["s9"]})
    names = [s.name for s in fake.seen]
    after_probe = names[names.index("0123456789abcdef._domainkey.shop.dev") + 1 :]
    assert [n for n in after_probe if "._domainkey." in n] == ["s9._domainkey.shop.dev"]
    assert res.wildcard == {"shop.dev": True} and res.selectors_tried == {"shop.dev": 1}


async def test_requested_selectors_come_before_the_common_list(session_factory):
    with FakeDns(dict(ZONE)) as fake:
        res, _, _ = await go(fake, session_factory, selectors={"shop.dev": ["s9"]})
    dkim = [s.name for s in fake.seen if "._domainkey." in s.name and "0123" not in s.name]
    assert dkim[0] == "s9._domainkey.shop.dev" and res.selectors_tried == {"shop.dev": 8}
    assert obs_of(res, "dkim", "s9._domainkey.shop.dev").state == "missing"


async def test_the_scan_cap_stops_at_five_packets(session_factory, monkeypatch):
    caps(monkeypatch, max_queries_per_scan=5)
    with FakeDns(dict(ZONE)) as fake:
        res, egress, plain = await go(fake, session_factory)
    assert len(fake.seen) == 5 and len(egress) == 5
    assert res.capped and res.stopped == "cap_reached" and res.denied > 0
    assert obs_of(res, "mta_sts", "_mta-sts.shop.dev").note == "not looked up: limit reached"
    assert obs_of(res, "bimi", "default._bimi.shop.dev").state == "lookup_failed"
    assert not [r for r in res.records if r.type == "dkim"]  # guessed selectors are never written
    warns = [e.message for e in plain if e.level == "warn"]
    assert warns.count("Stopped after 5 DNS lookups (the limit for one check)") == 1


async def test_the_per_domain_cap_leaves_the_next_domain_alone(session_factory, monkeypatch):
    caps(monkeypatch, max_queries_per_domain=4)
    with FakeDns(dict(ZONE)) as fake:
        res, _, plain = await go(fake, session_factory, ("shop.dev", "two.dev"))
    shop = [s for s in fake.seen if not s.name.endswith("two.dev")]
    two = [s for s in fake.seen if s.name.endswith("two.dev")]
    assert len(shop) == 4 and len(two) == 4
    assert res.capped and res.stopped is None
    assert any(
        e.level == "warn" and e.message == "Stopped looking up shop.dev after 4 lookups"
        for e in plain
    )
    assert obs_of(res, "tls_rpt", "_smtp._tls.two.dev").note == "not looked up: limit reached"


async def test_the_wall_clock_stops_the_phase(session_factory, monkeypatch):
    caps(monkeypatch, wall_s=0.5, query_timeout_s=3.0, name_lifetime_s=8.0)
    zone = {**ZONE, ("shop.dev", "TXT"): delay(3, answer("v=spf1 -all"))}
    with FakeDns(zone) as fake:
        t = time.monotonic()
        res, _, plain = await go(fake, session_factory)
    assert time.monotonic() - t < 1.5
    assert res.stopped == "wall_exceeded"
    assert obs_of(res, "spf", "shop.dev").note in ("not looked up: time limit reached", "timed out")
    assert obs_of(res, "mta_sts", "_mta-sts.shop.dev").note == "not looked up: time limit reached"
    assert any(e.message == "Stopped after 0.5 s (the time limit for one check)" for e in plain)


async def test_a_private_include_target_never_leaves_the_process(session_factory):
    with FakeDns({("shop.dev", "TXT"): answer("v=spf1 include:internal.corp -all")}) as fake:
        res, _, plain = await go(fake, session_factory)
    assert not [s for s in fake.seen if "internal.corp" in s.name]
    rec = obs_of(res, "spf", "internal.corp")
    assert (rec.state, rec.note) == ("refused", "a private name")
    assert res.refused == ["internal.corp"]
    assert any(
        e.level == "warn" and e.message == "Not looked up: internal.corp is a private name"
        for e in plain
    )


async def test_more_than_ten_private_names_are_summarised(session_factory):
    def apex(d):
        return answer("v=spf1 " + " ".join(f"include:{d}{i}.corp" for i in range(6)) + " -all")

    with FakeDns({("shop.dev", "TXT"): apex("s"), ("two.dev", "TXT"): apex("t")}) as fake:
        res, _, plain = await go(fake, session_factory, ("shop.dev", "two.dev"))
    assert not [s for s in fake.seen if s.name.endswith(".corp")] and len(res.refused) == 12
    private = [e.message for e in plain if e.message.startswith("Not looked up: ")]
    assert len(private) == 10
    assert "…and 2 more private names were not looked up" in [e.message for e in plain]


async def test_a_closed_resolver_port_fails_cleanly(session_factory):
    with FakeDns(dict(ZONE)) as fake:
        res, egress, _ = await go(
            fake, session_factory, resolvers=[Resolver("127.0.0.1", closed_udp_port())]
        )
    assert fake.seen == [] and res.records
    assert all(r.state == "lookup_failed" for r in res.records)
    assert all(r.note in ("no answer from this resolver", "timed out") for r in res.records)
    assert all(e.level == "warn" for e in egress)


async def test_long_answers_are_cut(session_factory):
    many = answer(*(f"x{i}" for i in range(60)))  # short: 60 RRs within the 1232-byte EDNS size
    zone = {**ZONE, ("_spf.mail.dev", "TXT"): many}
    with FakeDns(zone) as fake:
        res, _, _ = await go(fake, session_factory)
    rec = obs_of(res, "spf", "_spf.mail.dev")
    assert len(rec.values) == 50 and rec.note == "answer cut"
    assert [q.answers for q in res.queries if q.qname == "_spf.mail.dev"] == [60]
    assert rec.values[:2] == ("x0", "x1")


def test_a_txt_value_over_the_limit_is_cut():
    # FakeDns mirrors the 1232-byte EDNS size on TCP too, so this reply is built in place.
    long = "v=spf1 " + "a" * 5000
    reply = dns.message.make_response(dns.message.make_query("_spf.mail.dev.", "TXT"))
    chunks = " ".join(f'"{long[i : i + 255]}"' for i in range(0, len(long), 255))
    reply.answer.append(dns.rrset.from_text("_spf.mail.dev.", 300, "IN", "TXT", chunks))
    pkt = live._read_answer(reply, "_spf.mail.dev", dns.rdatatype.TXT)
    assert (pkt.outcome, pkt.cut, len(pkt.values[0])) == ("ok", True, 4096)
    assert pkt.values[0] == long[:4096]


async def test_every_datagram_endpoint_is_connected_to_its_resolver(session_factory, monkeypatch):
    # The R100 guard sees a datagram endpoint by its remote_addr; a Windows Proactor endpoint made
    # without one and used through sendto(data, addr) would slip past it.
    loop_cls = asyncio.base_events.BaseEventLoop
    real = loop_cls.create_datagram_endpoint
    remotes = []

    async def spy(self, factory, local_addr=None, remote_addr=None, **kwargs):
        remotes.append(remote_addr)
        return await real(self, factory, local_addr=local_addr, remote_addr=remote_addr, **kwargs)

    monkeypatch.setattr(loop_cls, "create_datagram_endpoint", spy)
    with FakeDns(dict(ZONE)) as fake:
        await go(fake, session_factory)
    assert remotes == [("127.0.0.1", fake.port)] * len(fake.seen)


async def test_an_answer_without_the_record_tag_is_missing(session_factory):
    zone = {**ZONE, ("_mta-sts.shop.dev", "TXT"): answer("hello")}
    with FakeDns(zone) as fake:
        res, _, _ = await go(fake, session_factory)
    assert obs_of(res, "mta_sts", "_mta-sts.shop.dev").state == "missing"
    assert obs_of(res, "tls_rpt", "_smtp._tls.shop.dev").state == "missing"


def test_discover_resolvers(settings, monkeypatch):
    made = []

    class Stub:
        def __init__(self, configure):
            made.append(configure)
            self.nameservers = [
                "192.168.1.1",
                "192.168.1.1",
                "fe80::1%en0",
                "10.0.0.1",
                "10.0.0.2",
            ]

    monkeypatch.setattr(live.dns.resolver, "Resolver", Stub)
    assert discover_resolvers(settings) == [
        Resolver("192.168.1.1"),
        Resolver("fe80::1%en0"),
        Resolver("10.0.0.1"),
    ]
    assert made == [True]
    assert [r.label for r in discover_resolvers(settings)] == [
        "192.168.1.1",
        "fe80::1%en0",
        "10.0.0.1",
    ]

    class Raising:
        def __init__(self, configure):
            raise OSError("no resolv.conf")

    monkeypatch.setattr(live.dns.resolver, "Resolver", Raising)
    with pytest.raises(NoResolver):
        discover_resolvers(settings)

    class Empty:
        def __init__(self, configure):
            self.nameservers = []

    monkeypatch.setattr(live.dns.resolver, "Resolver", Empty)
    with pytest.raises(NoResolver):
        discover_resolvers(settings)

    class DohOnly:
        def __init__(self, configure):
            self.nameservers = ["https://doh.example/dns-query", "", "192.168.1.1"]

    monkeypatch.setattr(live.dns.resolver, "Resolver", DohOnly)
    assert discover_resolvers(settings) == [Resolver("192.168.1.1")]  # plain DNS only

    made.clear()
    monkeypatch.setattr(live.dns.resolver, "Resolver", Stub)
    test_settings = settings.model_copy(update={"dns_resolver_for_tests": "127.0.0.1:5353"})
    assert discover_resolvers(test_settings) == [Resolver("127.0.0.1", 5353)]
    assert made == [] and Resolver("127.0.0.1", 5353).label == "127.0.0.1:5353"
    assert (
        str(NoResolver(live.NO_RESOLVER_TEXT)) == "VibeScan could not find this PC's DNS resolver"
    )
    assert live.NO_RESOLVER_HINT == "Check your network connection, or paste the records instead"


async def test_opt_in_reader_caches_for_its_ttl(session_factory):
    now = [100.0]
    write_settings(session_factory, {"allow_dns_live": True})
    opt_in = OptIn(session_factory, ttl_s=10, clock=lambda: now[0])
    assert opt_in() is False  # nothing read yet: the callable never touches the database
    await opt_in.refresh()
    assert opt_in() is True
    write_settings(session_factory, {"allow_dns_live": False})
    now[0] += 9.9
    await opt_in.refresh()
    assert opt_in() is True
    now[0] += 0.1
    assert opt_in() is True  # only refresh() reads again
    await opt_in.refresh()
    assert opt_in() is False


async def test_no_database_work_runs_on_the_event_loop_thread(session_factory, monkeypatch):
    """Spec §9.2: every ScanEvents write and the opt-in read run in a worker thread (I2)."""
    loop_thread = threading.get_ident()
    on_loop: list[str] = []

    def watch(name, fn):
        def wrapper(*args, **kwargs):
            if threading.get_ident() == loop_thread:
                on_loop.append(name)
            return fn(*args, **kwargs)

        return wrapper

    for name in ("egress", "log", "progress"):
        monkeypatch.setattr(ScanEvents, name, watch(name, getattr(ScanEvents, name)))
    monkeypatch.setattr(live, "read_settings", watch("read_settings", live.read_settings))
    write_settings(session_factory, {"allow_dns_live": True})
    zone = {**ZONE, ("shop.dev", "TXT"): answer("v=spf1 include:internal.corp -all")}
    sid = seed_scan(
        session_factory, None, kind="email", status="running", target={"label": "Email · x"}
    )
    events = ScanEvents(session_factory, sid)
    band = events.band(10, 80)
    with FakeDns(zone) as fake:
        res = await run_live(
            ["shop.dev"],
            resolvers=[Resolver("127.0.0.1", fake.port)],
            events=events,
            scan_id=sid,
            cancel=CancelToken(),
            opt_in=OptIn(session_factory),
            selectors={},
            header_selectors={},
            providers=(),
            progress=lambda done, total: band.at(done / total),
        )
    with session_factory() as s:
        rows = s.scalars(select(ScanEvent).where(ScanEvent.scan_id == sid)).all()
    egress = [e for e in rows if e.type == "egress"]
    assert len(egress) == len(fake.seen) == len(res.queries) > 0
    assert any(e.message == "Not looked up: internal.corp is a private name" for e in rows)
    assert any(e.message.startswith("Looked up ") for e in rows)
    assert events.pct > 10
    assert on_loop == []


def test_selector_order():
    assert selector_order(["s9", "s1"], ["s9", "h1"], ["sendgrid", "nobody"], guess=False) == [
        "s9",
        "s1",
        "h1",
        "s2",
        "smtpapi",
    ]
    full = selector_order(["S9"], [], ["microsoft"], guess=True)
    assert full[:3] == ["s9", "selector1", "selector2"] and full[3:] == [
        s for s in COMMON_SELECTORS if s not in ("selector1", "selector2")
    ]
    assert len(COMMON_SELECTORS) == 20 and PROVIDER_SELECTORS["zoho"] == ("zoho", "zmail")
