import asyncio
import dataclasses
import errno
import time

import pytest

from app.jobs.cancel import CancelToken
from app.netpolicy import NETWORK_CAPS, EgressDenied
from app.network import transport
from app.network.observations import PhaseResult
from app.network.ports import PORT_PLAN
from app.network.tcp_scan import UNREACHABLE_AFTER, is_unreachable, new_obs, run_ports
from tests.fakes import netbox as fk
from tests.network_helpers import make_plan, transport_for

IP = "127.0.0.1"


async def eventually(check, timeout_s=2.0):
    deadline = time.monotonic() + timeout_s
    while not check() and time.monotonic() < deadline:
        await asyncio.sleep(0.01)
    return check()


def fake_seam(monkeypatch, make_exc):
    """Replace the connect seam with one that raises `make_exc()`; returns the call list."""
    calls: list[tuple[str, int]] = []

    async def opener(ip, port, **_kwargs):
        calls.append((ip, port))
        raise make_exc()

    monkeypatch.setattr(transport, "OPEN_CONNECTION", opener)
    return calls


def ten_slots():
    return {spec.port: 40000 + i for i, spec in enumerate(PORT_PLAN[:10])}


async def scan(plan, *, progress=None, cancel=None):
    obs = new_obs(plan)
    kwargs = {"progress": progress} if progress is not None else {}
    async with transport_for(plan, cancel=cancel) as t:
        result = await run_ports(t, plan, obs, **kwargs)
    return obs, result, t


def test_new_obs_has_one_skipped_port_per_planned_port():
    plan = make_plan({22: 40001, 6379: 40002}, custom={7000: 40003})
    obs = new_obs(plan)
    assert list(obs.targets) == [IP]
    target = obs.targets[IP]
    assert (target.ip, target.label, target.reachable) == (IP, plan.label, True)
    assert {p: (o.real_port, o.state, o.custom) for p, o in target.ports.items()} == {
        22: (40001, "skipped", False),
        6379: (40002, "skipped", False),
        7000: (40003, "skipped", True),
    }
    assert target.ports[22].service == "ssh" and target.ports[22].probed == set()


async def test_open_closed_and_one_connect_per_port(netbox):
    fake = netbox.add(fk.redis(), plan_port=6379)
    netbox.close_slot(3306)
    plan = make_plan(netbox.slots())
    seen: list[float] = []
    obs, result, t = await scan(plan, progress=seen.append)
    ports = obs.targets[IP].ports
    assert (ports[6379].state, ports[3306].state) == ("open", "closed")
    assert ports[6379].connect_ms is not None and ports[6379].connect_ms >= 0
    assert ports[3306].connect_ms is None
    assert all(p.probed == {"net_ports"} for p in ports.values())
    assert await eventually(lambda: len(fake.conns) == 1 and fake.conns[0].closed_at is not None)
    assert fake.received_all == b"" and fake.violations == []
    assert t.ledger.totals.connections == 2 and t.ledger.totals.bytes_out == 0
    assert result == PhaseResult("ran", None, 2, 2)
    assert seen == [0.5, 1.0]


async def test_loopback_timeout_is_closed_and_private_timeout_is_filtered(monkeypatch):
    calls = fake_seam(monkeypatch, TimeoutError)
    slots = {22: 40001, 80: 40002, 443: 40003}
    obs, result, _ = await scan(make_plan(slots))
    assert {p.state for p in obs.targets[IP].ports.values()} == {"closed"}
    assert result == PhaseResult("ran", None, 3, 3)

    obs, result, _ = await scan(make_plan(slots, scope="private"))
    assert {p.state for p in obs.targets[IP].ports.values()} == {"filtered"}
    assert obs.targets[IP].reachable is True
    assert result == PhaseResult("skipped", "target_unreachable", 3, 3)
    assert len(calls) == 6


def winerror_10065() -> OSError:
    exc = OSError(None, "x")
    exc.winerror = 10065
    return exc


@pytest.mark.parametrize(
    "make_exc",
    [lambda: OSError(errno.EHOSTUNREACH, "x"), winerror_10065],
    ids=["errno", "winerror"],
)
async def test_three_unreachable_errors_stop_the_target(monkeypatch, make_exc):
    calls = fake_seam(monkeypatch, make_exc)
    obs, result, _ = await scan(make_plan(ten_slots(), scope="private"))
    target = obs.targets[IP]
    assert len(calls) == UNREACHABLE_AFTER == 3
    assert target.reachable is False
    states = [p.state for p in target.ports.values()]
    assert states.count("skipped") == 7 and states.count("filtered") == 3
    assert sum(1 for p in target.ports.values() if p.probed) == 3
    assert result == PhaseResult("skipped", "target_unreachable", 3, 10)


async def test_an_answer_between_unreachable_errors_resets_the_count(monkeypatch):
    answers = iter(
        [OSError(errno.ENETUNREACH, "x"), OSError(errno.ENETUNREACH, "x"), ConnectionRefusedError()]
        + [OSError(errno.ENETUNREACH, "x")] * 7
    )
    calls = fake_seam(monkeypatch, lambda: next(answers))
    caps = dataclasses.replace(NETWORK_CAPS["private"], concurrency=1)
    obs, result, _ = await scan(make_plan(ten_slots(), scope="private", caps=caps))
    target = obs.targets[IP]
    assert len(calls) == 6 and target.reachable is False
    assert [p.state for p in target.ports.values()].count("closed") == 1
    assert result.status == "skipped" and result.reason == "target_unreachable"


@pytest.mark.parametrize(
    ("exc", "expected"),
    [
        (OSError(errno.ENETUNREACH, "x"), True),
        (OSError(errno.EHOSTUNREACH, "x"), True),
        (OSError(errno.ECONNRESET, "x"), False),
        (OSError(None, "x"), False),
    ],
)
def test_is_unreachable_reads_errno(exc, expected):
    assert is_unreachable(exc) is expected


@pytest.mark.parametrize(("code", "expected"), [(10051, True), (10065, True), (10061, False)])
def test_is_unreachable_reads_winerror(code, expected):
    exc = OSError(None, "x")
    exc.winerror = code
    assert is_unreachable(exc) is expected


async def test_cap_reached_stops_opening_and_reports_partial(netbox):
    for plan_port in (22, 80, 443, 6379):
        netbox.close_slot(plan_port)
    caps = dataclasses.replace(NETWORK_CAPS["loopback"], max_connections=2)
    obs, result, t = await scan(make_plan(netbox.slots(), caps=caps))
    ports = list(obs.targets[IP].ports.values())
    probed = [p for p in ports if p.probed == {"net_ports"}]
    skipped = [p for p in ports if p.state == "skipped"]
    assert len(probed) == 2 and {p.state for p in probed} == {"closed"}
    assert len(skipped) == 2 and all(p.probed == set() for p in skipped)
    assert t.ledger.totals.connections == 2
    assert result == PhaseResult("partial", "cap_reached", 2, 4)


async def test_the_wall_clock_stops_opening_and_reports_time_limit(netbox):
    netbox.close_slot(22)
    caps = dataclasses.replace(NETWORK_CAPS["loopback"], wall_s=0.0)
    obs, result, t = await scan(make_plan(netbox.slots(), caps=caps))
    assert obs.targets[IP].ports[22].state == "skipped"
    assert t.ledger.totals.connections == 0
    assert result == PhaseResult("partial", "time_limit", 0, 1)


async def test_cancel_propagates(netbox):
    netbox.close_slot(22)
    token = CancelToken()
    token.set()
    with pytest.raises(EgressDenied) as exc:
        await scan(make_plan(netbox.slots()), cancel=token)
    assert exc.value.code == "cancelled"


async def test_no_planned_port_ran_nothing():
    obs, result, t = await scan(make_plan({}))
    assert obs.targets[IP].ports == {} and t.ledger.totals.connections == 0
    assert result == PhaseResult("ran", None, 0, 0)
