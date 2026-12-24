"""Cost-weighted progress bands for the static pipeline (pure, no I/O)."""

from __future__ import annotations

import math
from dataclasses import dataclass

EXTRACT_BAND = (0, 8)
INVENTORY_BAND = (8, 12)
SCANNER_SPAN = (12, 76)
ANALYZERS_BAND = (76, 84)  # M3 route analyzer (R76)
SUMMARY_STEPS = (84, 90, 96)  # scoring, persisted coverage/summary, carry-forward
BANDIT_BASE_S, BANDIT_BYTES_PER_S = 2.0, 400_000
SEMGREP_BASE_S, SEMGREP_BYTES_PER_S = 12.0, 60_000
ANALYZER_BASE_S, ANALYZER_BYTES_PER_S = 1.0, 4_000_000
MIN_BANDIT_POINTS = 4
TICK_CEILING = 0.95


@dataclass(frozen=True)
class ScannerBands:
    bandit: tuple[int, int] | None
    semgrep: tuple[int, int] | None
    est_bandit_s: float
    est_semgrep_s: float
    est_analyzer_s: float = 0.0


def plan_scanner_bands(
    py_bytes: int,
    semgrep_bytes: int,
    *,
    bandit_runs: bool,
    semgrep_runs: bool,
    analyzer_bytes: int = 0,
) -> ScannerBands:
    """Split SCANNER_SPAN between the scanners that run, weighted by estimated seconds.

    The analyzer always has its own fixed ANALYZERS_BAND; only its time estimate (for the
    tick curve) is computed here, from the bytes of its candidate files."""
    est_bandit = BANDIT_BASE_S + py_bytes / BANDIT_BYTES_PER_S if bandit_runs else 0.0
    est_semgrep = SEMGREP_BASE_S + semgrep_bytes / SEMGREP_BYTES_PER_S if semgrep_runs else 0.0
    est_analyzer = ANALYZER_BASE_S + analyzer_bytes / ANALYZER_BYTES_PER_S
    lo, hi = SCANNER_SPAN
    if bandit_runs and semgrep_runs:
        wb = max(MIN_BANDIT_POINTS, round((hi - lo) * est_bandit / (est_bandit + est_semgrep)))
        return ScannerBands((lo, lo + wb), (lo + wb, hi), est_bandit, est_semgrep, est_analyzer)
    return ScannerBands(
        SCANNER_SPAN if bandit_runs else None,
        SCANNER_SPAN if semgrep_runs else None,
        est_bandit,
        est_semgrep,
        est_analyzer,
    )


def tick_fraction(elapsed_s: float, est_s: float) -> float:
    """Saturating curve for a running scanner: rises toward, never reaches, completion."""
    if est_s <= 0:
        return TICK_CEILING
    return min(TICK_CEILING, 1 - math.exp(-max(0.0, elapsed_s) / est_s))
