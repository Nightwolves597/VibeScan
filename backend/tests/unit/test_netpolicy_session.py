"""Close-on-cancel egress session, kill switch and egress logging (contract R71, R72)."""

import asyncio
import time

import pytest
from sqlalchemy import select

from app.db.models import ScanEvent
from app.jobs.cancel import CancelToken
from app.jobs.events import ScanEvents
from app.netpolicy import (
    EGRESS_MESSAGE_MAX,
    EgressDenied,
    egress_session,
    kill_all,
    live_sessions,
    log_egress,
)
from tests.seed import seed_scan


class FakeConn:
    def __init__(self):
        self.closed = 0

    def close(self):
        self.closed += 1


def session(token, **kw):
    args = {"limits": {"connections": 2}, "concurrency": 2, "wall_s": 30.0, "poll_s": 0.05} | kw
    return egress_session("network", "s1", cancel=token, **args)


async def test_cancel_closes_tracked_objects_within_one_poll():
    token = CancelToken()
    async with session(token) as s:
        conn = s.track(FakeConn())
        token.set()
        await asyncio.sleep(0.12)
        assert conn.closed == 1 and s.reason == "cancelled"
        with pytest.raises(EgressDenied) as exc:
            s.check()
        assert exc.value.code == "cancelled"
    assert conn.closed == 1  # closed once, not again on exit


async def test_exit_closes_what_is_still_tracked_and_unregisters():
    async with session(CancelToken()) as s:
        conn = s.track(FakeConn())
        assert live_sessions() == [("network", "s1")]
    assert conn.closed == 1 and live_sessions() == []


async def test_untracked_objects_are_left_to_their_owner():
    async with session(CancelToken()) as s:
        conn = s.track(FakeConn())
        s.untrack(conn)
    assert conn.closed == 0


async def test_count_raises_exactly_past_the_limit():
    async with session(CancelToken()) as s:
        s.count("connections")
        s.count("connections")
        assert s.remaining("connections") == 0
        with pytest.raises(EgressDenied) as exc:
            s.count("connections")
        assert exc.value.code == "cap_reached"
        with pytest.raises(KeyError):
            s.count("http")


async def test_kill_all_by_kind_leaves_other_kinds_alone():
    async with (
        session(CancelToken()) as net,
        egress_session(
            "email",
            "s2",
            cancel=CancelToken(),
            limits={"queries": 120},
            concurrency=8,
            wall_s=60,
            poll_s=0.05,
        ) as mail,
    ):
        conn = net.track(FakeConn())
        assert kill_all("disabled", kind="network") == 1
        await asyncio.sleep(0.12)
        with pytest.raises(EgressDenied) as exc:
            net.check()
        assert exc.value.code == "killed" and conn.closed == 1
        mail.check()  # still open


async def test_wall_clock_closes_the_session():
    now = [0.0]
    async with session(CancelToken(), wall_s=1.0, clock=lambda: now[0]) as s:
        conn = s.track(FakeConn())
        now[0] = 1.5
        await asyncio.sleep(0.12)
        assert conn.closed == 1 and s.reason == "wall_exceeded"


async def test_a_failing_close_is_logged_and_the_others_still_close(caplog):
    class Broken:
        def close(self):
            raise OSError("boom")

    token = CancelToken()
    async with session(token) as s:
        s.track(Broken())
        good = s.track(FakeConn())
        token.set()
        await asyncio.sleep(0.12)
        assert good.closed == 1 and s.reason == "cancelled"
    assert "boom" in caplog.text


async def test_opt_in_off_denies_without_closing():
    allowed = [True]
    async with session(CancelToken(), opt_in=lambda: allowed[0]) as s:
        s.check()
        allowed[0] = False
        with pytest.raises(EgressDenied) as exc:
            s.check()
        assert exc.value.code == "opt_in_off" and s.reason is None


async def test_slot_and_pace_bound_concurrency_and_spacing():
    peak, active, stamps = [0], [0], []
    async with session(CancelToken(), concurrency=2, min_interval_s=0.05) as s:

        async def one():
            await s.pace()
            stamps.append(time.monotonic())
            async with s.slot():
                active[0] += 1
                peak[0] = max(peak[0], active[0])
                # Held for more than two intervals: without the slot a third holder would join.
                await asyncio.sleep(0.12)
                active[0] -= 1

        await asyncio.gather(*(one() for _ in range(5)))
    assert peak[0] == 2
    assert all(b - a >= 0.049 for a, b in zip(stamps, stamps[1:], strict=False))


def test_log_egress_writes_one_egress_row(session_factory):
    sid = seed_scan(
        session_factory, None, kind="network", status="running", target={"label": "nas"}
    )
    ev = ScanEvents(session_factory, sid)
    log_egress(ev, "network", "192.168.1.20", 5432, "tcp", outcome="open", purpose="connect", ms=12)
    log_egress(ev, "network", "::1", 6379, "tcp", outcome="denied", purpose="connect")
    log_egress(
        ev,
        "email",
        "192.168.1.1",
        53,
        "udp",
        outcome="ok",
        purpose="dns",
        ms=23,
        detail="TXT a\x1bb" + "x" * 300,
    )
    with session_factory() as s:
        rows = s.scalars(
            select(ScanEvent).where(ScanEvent.type == "egress").order_by(ScanEvent.id)
        ).all()
    assert [(r.phase, r.level, r.file) for r in rows] == [
        ("connect", "info", "192.168.1.20:5432"),
        ("connect", "warn", "[::1]:6379"),
        ("dns", "info", "192.168.1.1:53"),
    ]
    assert rows[0].message == "tcp 192.168.1.20:5432 → open (12 ms)"
    assert rows[1].message == "tcp [::1]:6379 → denied"
    assert rows[2].message.startswith("udp 192.168.1.1:53 → ok (23 ms) · TXT a�b")
    assert len(rows[2].message) == EGRESS_MESSAGE_MAX


def test_egress_row_without_port_and_with_an_explicit_level():
    from app.netpolicy import egress_row

    row = egress_row("nas.local", None, "dns", outcome="ok", phase="dns", level="error")
    assert (row.address, row.message, row.level) == ("nas.local", "dns nas.local → ok", "error")


async def test_sessions_with_the_same_key_coexist():
    async with egress_session(
        "network",
        "",
        cancel=CancelToken(),
        limits={"resolve": 1},
        concurrency=1,
        wall_s=5,
        poll_s=0.05,
    ) as one:
        async with egress_session(
            "network",
            "",
            cancel=CancelToken(),
            limits={"resolve": 1},
            concurrency=1,
            wall_s=5,
            poll_s=0.05,
        ) as two:
            assert live_sessions() == [("network", ""), ("network", "")]
            assert kill_all("disabled") == 2
            for s in (one, two):
                with pytest.raises(EgressDenied):
                    s.check()
        assert live_sessions() == [("network", "")]
    assert live_sessions() == []
