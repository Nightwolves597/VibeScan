"""Post-inventory step registry (contract R74)."""

import time
from pathlib import Path

import pytest

from app.jobs import hooks
from app.jobs.cancel import ScanCancelled
from app.jobs.hooks import PostInventoryContext


class FakeEvents:
    def __init__(self):
        self.logs, self.diagnostics = [], []

    def log(self, phase, message, *, level="info", pct=None):
        self.logs.append((phase, message, level))

    def diagnostic(self, key, value):
        self.diagnostics.append((key, value))


def ctx(events, **kw):
    return PostInventoryContext(
        scan_id="s1", src=Path("."), files=[], check=lambda: None, events=events, **kw
    )


def test_steps_run_in_order_and_only_declared_keys_are_merged():
    order = []
    hooks.register_post_inventory(
        "test_a",
        lambda c: order.append("test_a") or {"test_keys": [1], "junk": 2},
        keys=("test_keys",),
    )
    hooks.register_post_inventory(
        "test_b", lambda c: order.append("test_b") or {"test_b_key": "x"}, keys=("test_b_key",)
    )
    ev = FakeEvents()
    assert hooks.run_post_inventory(ctx(ev)) == {"test_keys": [1], "test_b_key": "x"}
    assert order == ["test_a", "test_b"] and hooks.post_inventory_steps() == ["test_a", "test_b"]
    ((key, value),) = ev.diagnostics
    assert key == "inventory_steps" and [v["status"] for v in value.values()] == ["ok", "ok"]


def test_a_failing_step_is_isolated():
    def boom(c):
        raise RuntimeError("boom")

    hooks.register_post_inventory("test_a", boom, keys=("test_keys",))
    ev = FakeEvents()
    assert hooks.run_post_inventory(ctx(ev)) == {}
    assert ev.logs == [("inventory", "test_a failed: RuntimeError: boom", "warn")]
    assert ev.diagnostics[0][1]["test_a"] | {"duration_s": 0} == {
        "status": "failed",
        "duration_s": 0,
        "error": "RuntimeError: boom",
    }


def test_cancel_propagates():
    def stop(c):
        raise ScanCancelled()

    hooks.register_post_inventory("test_a", stop, keys=("test_keys",))
    with pytest.raises(ScanCancelled):
        hooks.run_post_inventory(ctx(FakeEvents()))


def test_an_overrunning_step_loses_its_keys():
    hooks.register_post_inventory(
        "test_a", lambda c: time.sleep(0.01) or {"test_keys": [1]}, keys=("test_keys",)
    )
    ev = FakeEvents()
    assert hooks.run_post_inventory(ctx(ev, deadline_s=0.0)) == {}
    assert ev.logs == [
        ("inventory", "test_a took too long (0.0 s); its results were dropped", "warn")
    ]
    assert ev.diagnostics[0][1]["test_a"]["status"] == "overrun"


def test_reserved_or_empty_keys_are_refused_and_no_steps_write_nothing():
    with pytest.raises(ValueError):
        hooks.register_post_inventory("test_a", lambda c: {}, keys=("grade",))
    with pytest.raises(ValueError):
        hooks.register_post_inventory("test_a", lambda c: {}, keys=())
    ev = FakeEvents()
    assert hooks.run_post_inventory(ctx(ev)) == {} and ev.diagnostics == []
    hooks.register_post_inventory("test_a", lambda c: {}, keys=("test_keys",))
    hooks.clear_hooks()
    assert hooks.post_inventory_steps() == []


def test_re_registering_a_name_replaces_it_in_place():
    hooks.register_post_inventory("test_a", lambda c: {"test_keys": 1}, keys=("test_keys",))
    hooks.register_post_inventory("test_b", lambda c: {"test_b_key": 2}, keys=("test_b_key",))
    hooks.register_post_inventory(
        "test_a", lambda c: {"test_new": 3, "test_keys": 1}, keys=("test_new",)
    )
    assert hooks.post_inventory_steps() == ["test_a", "test_b"]
    assert hooks.run_post_inventory(ctx(FakeEvents())) == {"test_new": 3, "test_b_key": 2}
