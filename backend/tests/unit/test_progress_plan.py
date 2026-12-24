import math

import pytest

from app.jobs.progress_plan import ScannerBands, plan_scanner_bands, tick_fraction


def test_both_scanners_split_the_span_by_estimated_seconds():
    assert plan_scanner_bands(0, 0, bandit_runs=True, semgrep_runs=True) == ScannerBands(
        (12, 21), (21, 76), 2.0, 12.0, 1.0
    )
    assert (
        plan_scanner_bands(
            0, 0, bandit_runs=True, semgrep_runs=True, analyzer_bytes=4_000_000
        ).est_analyzer_s
        == 2.0
    )


def test_bandit_keeps_at_least_four_points():
    bands = plan_scanner_bands(0, 60_000_000, bandit_runs=True, semgrep_runs=True)
    assert (bands.bandit, bands.semgrep) == ((12, 16), (16, 76))


@pytest.mark.parametrize(
    "bandit,semgrep,expected",
    [
        (True, False, ((12, 76), None)),
        (False, True, (None, (12, 76))),
        (False, False, (None, None)),
    ],
)
def test_a_scanner_that_does_not_run_gets_no_band(bandit, semgrep, expected):
    bands = plan_scanner_bands(800_000, 600_000, bandit_runs=bandit, semgrep_runs=semgrep)
    assert (bands.bandit, bands.semgrep) == expected


def test_tick_fraction_rises_and_never_claims_completion():
    assert tick_fraction(0, 10) == 0.0
    assert tick_fraction(10, 10) == pytest.approx(1 - math.exp(-1))
    assert tick_fraction(1000, 10) == 0.95 and tick_fraction(5, 0) == 0.95
