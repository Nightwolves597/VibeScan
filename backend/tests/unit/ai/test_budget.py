import pytest

from app.ai import budget
from app.ai.budget import Budget, PlannedUnit, Speeds


def test_formulas():
    assert budget.est_s(1000, 150, Speeds(12, 120)) == pytest.approx(20 + 1000 / 120 + 150 / 12)
    # R47: room for a verbose small model's items at their grammar caps (~150-170 tokens each)
    assert [budget.triage_num_predict(n) for n in (1, 4, 5)] == [300, 960, 1180]
    assert budget.review_num_predict(2, 1) == 1120 and budget.review_num_predict(3, 2) == 1820
    assert budget.review_num_predict(1, 1) == 820
    assert budget.ema(None, 10.0) == 10.0 and budget.ema(10.0, 20.0) == pytest.approx(13.0)
    assert budget.measured_speeds(400, 2_000_000_000, 120, 10_000_000_000) == Speeds(12.0, 200.0)
    assert budget.measured_speeds(0, 1, 1, 1) is None


def test_plan_order_is_stable_by_priority():
    units = [
        PlannedUnit("review", 4, 1, "r4"),
        PlannedUnit("triage", 3, 1, "t3"),
        PlannedUnit("triage", 1, 1, "t1a"),
        PlannedUnit("review", 2, 1, "r2"),
        PlannedUnit("triage", 1, 1, "t1b"),
    ]
    assert [u.payload for u in budget.order_plan(units)] == ["t1a", "t1b", "r2", "t3", "r4"]


def test_stop_rule_hard_stop_slowdown_and_eta():
    now = [100.0]
    b = Budget(60, clock=lambda: now[0])
    assert b.fits(60) and not b.fits(60.1)
    now[0] = 130.0
    assert b.used() == 30 and b.hard_remaining() == 90
    b.record(actual_s=40, estimated_s=20)
    assert b.slowdown == pytest.approx(1.3)
    assert b.eta([10, 10]) == 26
    assert b.eta([100]) == 30
    now[0] = 300.0
    assert b.hard_remaining() == 0 and b.eta([5]) == 0


def test_findings_estimate_for_the_settings_copy():
    # estimates plan for the full output cap, as the run's ETA and budget checks do
    assert budget.findings_estimate(10, Speeds(12, 120), model="qwen2.5-coder:1.5b") == 20
    assert budget.findings_estimate(10, Speeds(4, 40), model="qwen2.5-coder:7b") == 8
