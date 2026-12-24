import asyncio
import dataclasses

import pytest

from app.jobs.cancel import CancelToken
from app.netpolicy import NETWORK_CAPS, EgressDenied
from app.network import ratelimit
from app.network.consoles import run_http
from app.network.observations import (
    HttpObs,
    HttpPath,
    PhaseResult,
    PortObs,
    Probes,
    RateLimitObs,
    ScanObs,
    TargetObs,
)
from app.network.ratelimit import Candidate, end_text, pick_candidate, probe, run_ratelimit
from app.network.tcp_scan import new_obs, run_ports
from tests.fakes import netbox as fk
from tests.network_helpers import LOOPBACK, make_plan, transport_for


class FakeTime:
    def __init__(self):
        self.now, self.sleeps = 0.0, []

    def clock(self):
        return self.now

    async def sleep(self, s):
        self.sleeps.append(round(s, 3))
        self.now += s


async def run(box, factory, plan_port=80, **kw):
    fake = box.add(factory, plan_port=plan_port)
    plan = make_plan(box.slots())
    clock = FakeTime()
    async with transport_for(plan) as t:
        rl = await probe(
            t,
            Candidate("127.0.0.1", fake.port, "http", "/login", None),
            requests=20,
            spacing_s=0.5,
            sleep=clock.sleep,
            clock=clock.clock,
            **kw,
        )
    return rl, fake, clock


async def test_limited_after_the_fifth_answer(netbox):
    rl, fake, _ = await run(netbox, fk.http_limited(limit=5))
    assert (rl.outcome, rl.requests, rl.first_429_at) == ("limited", 6, 6)
    assert rl.statuses == [200] * 5 + [429] and "retry-after" in rl.headers
    assert len(fake.requests) == 6 and fake.violations == []


async def test_429_on_the_first_request_stops_at_once(netbox):
    rl, fake, clock = await run(netbox, fk.http_limited(limit=0))
    assert (rl.outcome, rl.requests, rl.first_429_at) == ("limited", 1, 1)
    assert len(fake.requests) == 1 and clock.sleeps == []


async def test_twenty_unlimited_answers_half_a_second_apart(netbox):
    rl, fake, clock = await run(netbox, fk.http_app(), plan_port=8080)
    assert (rl.outcome, rl.requests, rl.first_429_at) == ("not_observed", 20, None)
    assert clock.sleeps == [0.5] * 19 and {m for m, _ in fake.requests} == {"GET"}


async def test_a_server_error_stops_the_probe(netbox):
    rl, fake, _ = await run(netbox, fk.http_flaky(fail_at=3))
    assert (rl.outcome, rl.stop_reason, rl.requests) == ("stopped", "server_errors", 3)
    assert len(fake.requests) == 3


async def test_limit_headers_without_a_429(netbox):
    rl, _, _ = await run(netbox, fk.http_rate_headers())
    assert (rl.outcome, rl.requests) == ("headers_only", 20) and "ratelimit-limit" in rl.headers


async def test_a_slow_server_gets_one_pause_then_the_probe_stops(netbox, monkeypatch):
    monkeypatch.setattr(ratelimit, "SLOW_FLOOR_S", 0.1)
    rl, _, clock = await run(netbox, fk.http_slow_login(slow_from=4, delay_s=0.4))
    assert (rl.outcome, rl.stop_reason, rl.requests) == ("stopped", "slow", 5)
    assert 2.0 in clock.sleeps


# ---- more probe rules ---------------------------------------------------------------------


async def test_503_with_retry_after_is_a_limit(netbox):
    busy = fk.page(503, fk.TEXT, "Busy", Retry_After="5")
    rl, _, _ = await run(netbox, fk.HttpService("busy", lambda _p: busy))
    assert (rl.outcome, rl.requests, rl.first_429_at, rl.statuses) == ("limited", 1, 1, [503])
    assert rl.headers == ["retry-after"]


async def test_503_without_retry_after_is_a_server_error(netbox):
    busy = fk.page(503, fk.TEXT, "Busy")
    rl, _, _ = await run(netbox, fk.HttpService("busy", lambda _p: busy))
    assert (rl.outcome, rl.stop_reason, rl.requests) == ("stopped", "server_errors", 1)


async def test_headers_are_recorded_by_name_only(netbox):
    rl, _, _ = await run(netbox, fk.http_rate_headers())
    assert rl.headers == ["ratelimit-limit", "ratelimit-remaining"]
    assert all("99" not in h and "100" not in h for h in rl.headers)


async def test_a_slow_answer_followed_by_a_fast_retry_keeps_going(netbox, monkeypatch):
    monkeypatch.setattr(ratelimit, "SLOW_FLOOR_S", 0.1)
    count = 0

    async def answer(_path):
        nonlocal count
        count += 1
        if count == 4:
            await asyncio.sleep(0.4)
        return fk.LOGIN_PAGE

    rl, fake, clock = await run(netbox, fk.HttpService("hiccup", answer))
    assert (rl.outcome, rl.requests) == ("not_observed", 20)
    assert clock.sleeps.count(2.0) == 1 and len(fake.requests) == 20


async def test_a_slow_last_answer_stops_without_a_pause(netbox, monkeypatch):
    monkeypatch.setattr(ratelimit, "SLOW_FLOOR_S", 0.1)
    fake = netbox.add(fk.http_slow_login(slow_from=4, delay_s=0.4), plan_port=80)
    plan = make_plan(netbox.slots())
    clock = FakeTime()
    async with transport_for(plan) as t:
        rl = await probe(
            t,
            Candidate(LOOPBACK, fake.port, "http", "/login", None),
            requests=4,
            spacing_s=0.5,
            sleep=clock.sleep,
            clock=clock.clock,
        )
    assert (rl.outcome, rl.stop_reason, rl.requests) == ("stopped", "slow", 4)
    assert clock.sleeps == [0.5] * 3 and len(fake.requests) == 4


async def test_a_connection_error_stops_the_probe(netbox):
    port = netbox.close_slot(80)
    plan = make_plan(netbox.slots())
    clock = FakeTime()
    async with transport_for(plan) as t:
        rl = await probe(
            t,
            Candidate(LOOPBACK, port, "http", "/login", None),
            requests=20,
            spacing_s=0.5,
            sleep=clock.sleep,
            clock=clock.clock,
        )
    assert (rl.outcome, rl.stop_reason, rl.requests, rl.statuses) == (
        "stopped",
        "connection_error",
        1,
        [],
    )


async def test_cancel_during_the_probe_propagates(netbox):
    fake = netbox.add(fk.http_app(), plan_port=80)
    plan = make_plan(netbox.slots())
    token = CancelToken()
    clock = FakeTime()

    async def sleep(s):
        token.set()
        await clock.sleep(s)

    async with transport_for(plan, cancel=token) as t:
        with pytest.raises(EgressDenied) as caught:
            await probe(
                t,
                Candidate(LOOPBACK, fake.port, "http", "/login", None),
                requests=20,
                spacing_s=0.5,
                sleep=sleep,
                clock=clock.clock,
            )
    assert caught.value.code == "cancelled" and len(fake.requests) == 1


async def test_the_http_cap_stops_the_probe_as_partial(netbox):
    caps = dataclasses.replace(NETWORK_CAPS["loopback"], max_http=3)
    fake = netbox.add(fk.http_app(), plan_port=80)
    plan = make_plan(netbox.slots(), caps=caps)
    clock = FakeTime()
    async with transport_for(plan) as t:
        rl = await probe(
            t,
            Candidate(LOOPBACK, fake.port, "http", "/login", None),
            requests=20,
            spacing_s=0.5,
            sleep=clock.sleep,
            clock=clock.clock,
        )
    assert (rl.outcome, rl.stop_reason, rl.requests) == ("stopped", "cap_reached", 3)


async def test_the_host_header_names_the_plan_port(netbox):
    fake = netbox.add(fk.http_app(), plan_port=8080)
    plan = make_plan(netbox.slots())
    clock = FakeTime()
    async with transport_for(plan) as t:
        rl = await probe(
            t,
            Candidate(LOOPBACK, fake.port, "http", "/login", None, host_port=8080),
            requests=2,
            spacing_s=0.5,
            sleep=clock.sleep,
            clock=clock.clock,
        )
    assert rl.port == 8080 and {h["host"] for h in fake.seen_headers} == {"127.0.0.1:8080"}


# ---- candidate choice (pure) --------------------------------------------------------------


def _http(scheme, paths=(), *, password_form=False):
    return HttpObs(
        scheme=scheme,
        status=200,
        server=None,
        x_powered_by=None,
        hsts=False,
        title=None,
        password_form=password_form,
        landing=None,
        location=None,
        paths=[HttpPath(p, "GET", s, "exposed", "1k") for p, s in paths],
        error=None,
    )


def _obs(ports):
    return ScanObs({LOOPBACK: TargetObs(LOOPBACK, LOOPBACK, ports)})


def test_pick_candidate():
    plan = make_plan({80: 50080, 443: 50443, 8080: 50808})
    https = PortObs(443, 50443, "open", http=_http("https", [("/login", 404), ("/signin", 401)]))
    http = PortObs(80, 50080, "open", http=_http("http", [("/login", 200)]))
    assert pick_candidate(plan, _obs({80: http, 443: https})) == Candidate(
        LOOPBACK, 50443, "https", "/signin", None, host_port=443
    )
    root = PortObs(8080, 50808, "open", http=_http("http", [("/login", 404)], password_form=True))
    assert pick_candidate(plan, _obs({8080: root})) == Candidate(
        LOOPBACK, 50808, "http", "/", None, host_port=8080
    )
    plain = PortObs(80, 50080, "open", http=_http("http", [("/login", 404), ("/admin", 200)]))
    assert pick_candidate(plan, _obs({80: plain})) is None
    assert pick_candidate(plan, _obs({})) is None


def test_pick_candidate_follows_login_path_order_and_status():
    plan = make_plan({80: 50080}, host="shop.test")
    paths = [("/login", 302), ("/api/auth/login", 405), ("/signin", 500)]
    port = PortObs(80, 50080, "open", http=_http("http", paths))
    assert pick_candidate(plan, _obs({80: port})) == Candidate(
        LOOPBACK, 50080, "http", "/api/auth/login", "shop.test", host_port=80
    )


def test_pick_candidate_keeps_plan_order_within_a_scheme():
    plan = make_plan({8080: 50808, 80: 50080})
    first = PortObs(8080, 50808, "open", http=_http("http", [("/login", 200)]))
    second = PortObs(80, 50080, "open", http=_http("http", [("/login", 200)]))
    cand = pick_candidate(plan, _obs({80: second, 8080: first}))
    assert cand is not None and cand.host_port == 8080


# ---- the phase ----------------------------------------------------------------------------


async def test_phase_skip_reasons(netbox):
    plan = make_plan({80: 50080}, probes=Probes(rate_limit=True))
    async with transport_for(plan) as t:
        off = make_plan({80: 50080})
        obs = _obs({80: PortObs(80, 50080, "open", http=_http("http", [("/login", 200)]))})
        assert await run_ratelimit(t, off, obs) == PhaseResult("skipped", "probe_off")
        assert obs.rate_limit is None
        silent = _obs({80: PortObs(80, 50080, "open")})
        assert await run_ratelimit(t, plan, silent) == PhaseResult("skipped", "no_http_service")
        bare = _obs({80: PortObs(80, 50080, "open", http=_http("http", [("/login", 404)]))})
        assert await run_ratelimit(t, plan, bare) == PhaseResult("skipped", "no_login_page")
        assert bare.rate_limit is None
        assert t.ledger.totals.connections == 0


async def test_the_phase_counts_only_its_own_requests(netbox):
    """The HTTP phase's `/login` load is request 1 of the fake; the probe's 429 comes at 5."""
    fake = netbox.add(fk.http_limited(limit=5), plan_port=80)
    plan = make_plan(netbox.slots(), probes=Probes(rate_limit=True))
    clock = FakeTime()
    fractions = []
    async with transport_for(plan) as t:
        obs = new_obs(plan)
        await run_ports(t, plan, obs)
        await run_http(t, plan, obs)
        before = len(fake.requests)
        result = await run_ratelimit(
            t, plan, obs, progress=fractions.append, sleep=clock.sleep, clock=clock.clock
        )
    rl = obs.rate_limit
    assert rl is not None and (rl.outcome, rl.requests, rl.first_429_at) == ("limited", 5, 5)
    assert (rl.ip, rl.port, rl.scheme, rl.path) == (LOOPBACK, 80, "http", "/login")
    assert result == PhaseResult("ran", None, 5, 20)
    assert len(fake.requests) - before == 5 and fake.violations == []
    assert fractions[-1] == 1.0 and "net_ratelimit" in obs.targets[LOOPBACK].ports[80].probed
    assert end_text(rl) == "Login rate limit: limited after 5 requests"


async def test_a_stopped_probe_makes_the_phase_partial(netbox):
    netbox.add(fk.http_flaky(fail_at=4), plan_port=80)
    plan = make_plan(netbox.slots(), probes=Probes(rate_limit=True))
    clock = FakeTime()
    async with transport_for(plan) as t:
        obs = new_obs(plan)
        await run_ports(t, plan, obs)
        await run_http(t, plan, obs)
        result = await run_ratelimit(t, plan, obs, sleep=clock.sleep, clock=clock.clock)
    assert obs.rate_limit is not None and obs.rate_limit.stop_reason == "server_errors"
    assert result == PhaseResult("partial", "server_errors", obs.rate_limit.requests, 20)


def test_end_text():
    rl = RateLimitObs(
        LOOPBACK, 80, "http", "/login", "not_observed", 20, [200] * 20, None, [], None
    )
    assert end_text(rl) == "Login rate limit: not observed after 20 requests"
    one = RateLimitObs(LOOPBACK, 80, "http", "/login", "limited", 1, [429], 1, [], None)
    assert end_text(one) == "Login rate limit: limited after 1 request"
    assert end_text(None) is None
