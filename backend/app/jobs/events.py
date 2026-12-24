"""The single writer of scan events and progress.

`ScanEvents` keeps `scans.progress_pct` monotonic (only ever raised, through a guarded UPDATE),
never writes 100 except in `done()`, throttles progress writes and announces new findings as
typed events. A log-only instance (`touch_scan=False`) writes event rows and diagnostics but
never the scan's status, phase or progress (used by hooks and AI jobs after the scan is done).
Outbound traffic of non-code scans is logged as `egress` events, which never touch the scan row.
"""

import json
import math
import threading
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass

from sqlalchemy import func, select, update
from sqlalchemy.orm import Session, sessionmaker

from app.db.models import Scan, ScanEvent, utcnow
from app.findings.scoring import SEVERITY_ORDER
from app.findings.store import StoredFinding

FINDING_EVENTS_PER_BATCH = 12  # module-level so tests can lower them
FINDING_EVENTS_PER_SCAN = 40
ANNOUNCED_SEVERITIES = ("critical", "high", "medium")
PROGRESS_MIN_INTERVAL_S = 0.5
FINDING_TITLE_MAX = 200
DONE_PCT = 100
MAX_PCT = DONE_PCT - 1
LEVELS = ("info", "warn", "error")


@dataclass(frozen=True)
class EgressRow:
    """One outbound packet or lookup (R72); `address` is stored in `scan_events.file`."""

    phase: str
    level: str
    message: str
    address: str


def _clamp(pct: float | None) -> int | None:
    """Floor and clamp to [0, 99]; None for None, NaN and infinities."""
    if pct is None or not math.isfinite(pct):
        return None
    return max(0, min(MAX_PCT, math.floor(pct)))


def _raise_progress(s: Session, scan_id: str, pct: int) -> None:
    """The scan row is only ever raised: a lower or equal value is a no-op."""
    s.execute(
        update(Scan)
        .where(Scan.id == scan_id, Scan.progress_pct < pct)
        .values(progress_pct=pct)
        .execution_options(synchronize_session=False)
    )


class ScanEvents:
    def __init__(
        self,
        session_factory: sessionmaker[Session],
        scan_id: str,
        *,
        touch_scan: bool = True,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._sf = session_factory
        self._scan_id = scan_id
        self._touch_scan = touch_scan
        self._clock = clock
        self._lock = threading.Lock()
        self._pct = 0
        self._phase: str | None = None
        self._last_write = -math.inf
        self._finding_count: int | None = None  # finding events stored for this scan

    @property
    def scan_id(self) -> str:
        return self._scan_id

    @property
    def touch_scan(self) -> bool:
        return self._touch_scan

    @property
    def pct(self) -> int:
        """Highest percentage this instance wrote or saw (0 at start)."""
        return self._pct

    @property
    def phase(self) -> str | None:
        """Last phase passed to `log()` or `progress(phase=)` on this instance."""
        return self._phase

    def log(
        self, phase: str, message: str, *, level: str = "info", pct: float | None = None
    ) -> None:
        if level not in LEVELS:
            raise ValueError(f"unknown event level {level!r}")
        clamped = _clamp(pct)
        with self._lock, self._sf() as s:
            scan = s.get(Scan, self._scan_id)
            if scan is None:
                return  # no scan row: the FK would fail, so record nothing
            event_pct: int | None = None
            if self._touch_scan:
                if clamped is not None:
                    event_pct = max(scan.progress_pct, self._pct, clamped)
                    _raise_progress(s, self._scan_id, event_pct)
                scan.phase = phase
            s.add(
                ScanEvent(
                    scan_id=self._scan_id,
                    phase=phase,
                    level=level,
                    message=message,
                    progress_pct=event_pct,
                )
            )
            s.commit()
            self._phase = phase
            self._last_write = self._clock()
            seen = event_pct if event_pct is not None else clamped
            if seen is not None:
                self._pct = max(self._pct, seen)

    def progress(self, pct: float, *, phase: str | None = None, force: bool = False) -> None:
        clamped = _clamp(pct)
        if clamped is None:
            return
        with self._lock:
            if clamped <= self._pct:
                return  # force skips the time check, never the growth check
            now = self._clock()
            if not force and now - self._last_write < PROGRESS_MIN_INTERVAL_S:
                return
            if self._touch_scan:
                with self._sf() as s:
                    _raise_progress(s, self._scan_id, clamped)
                    if phase is not None:
                        s.execute(
                            update(Scan)
                            .where(Scan.id == self._scan_id)
                            .values(phase=phase)
                            .execution_options(synchronize_session=False)
                        )
                    s.commit()
                self._last_write = now
            self._pct = clamped
            if phase is not None:
                self._phase = phase

    def band(self, lo: int, hi: int) -> "ProgressBand":
        if not 0 <= lo <= hi <= MAX_PCT:
            raise ValueError(f"progress band must satisfy 0 <= lo <= hi <= {MAX_PCT}: {lo}, {hi}")
        return ProgressBand(self, lo, hi)

    def findings(self, rows: Sequence[StoredFinding]) -> int:
        """Announce just-inserted findings as events; returns how many events were written."""
        eligible = sorted(
            (r for r in rows if r.severity in ANNOUNCED_SEVERITIES),
            key=lambda r: (SEVERITY_ORDER.index(r.severity), r.file or "", r.line_start or 0),
        )
        with self._lock, self._sf() as s:
            if s.get(Scan, self._scan_id) is None:
                return 0
            if self._finding_count is None:
                self._finding_count = (
                    s.scalar(
                        select(func.count())
                        .select_from(ScanEvent)
                        .where(ScanEvent.scan_id == self._scan_id, ScanEvent.type == "finding")
                    )
                    or 0
                )
            room = max(0, FINDING_EVENTS_PER_SCAN - self._finding_count)
            chosen = eligible[: min(FINDING_EVENTS_PER_BATCH, room)]
            for r in chosen:
                s.add(
                    ScanEvent(
                        scan_id=self._scan_id,
                        phase="scan",
                        level="info",
                        message=r.title[:FINDING_TITLE_MAX],
                        type="finding",
                        finding_id=r.id,
                        severity=r.severity,
                        file=r.file,
                        line=r.line_start,
                        progress_pct=None,
                    )
                )
            if len(eligible) > len(chosen):
                more = len(rows) - len(chosen)
                noun = "finding" if more == 1 else "findings"
                s.add(
                    ScanEvent(
                        scan_id=self._scan_id,
                        phase=self._phase or "summary",
                        level="info",
                        message=f"…and {more:,} more {noun} (shown on the results page)",
                        progress_pct=None,
                    )
                )
            if chosen or len(eligible) > len(chosen):
                s.commit()
            self._finding_count += len(chosen)
            return len(chosen)

    def egress(self, rows: Sequence[EgressRow]) -> int:
        """Store `rows` as `egress` events in one transaction; returns how many were written.

        Never touches the scan row and applies no caps (the caller batches); a missing scan
        records nothing and returns 0.
        """
        for row in rows:
            if row.level not in LEVELS:
                raise ValueError(f"unknown event level {row.level!r}")
        with self._lock, self._sf() as s:
            if s.get(Scan, self._scan_id) is None:
                return 0
            for row in rows:
                s.add(
                    ScanEvent(
                        scan_id=self._scan_id,
                        type="egress",
                        phase=row.phase,
                        level=row.level,
                        message=row.message,
                        file=row.address,
                        progress_pct=None,
                    )
                )
            s.commit()
            return len(rows)

    def diagnostic(self, key: str, value: object) -> None:
        """Merge `{key: value}` into `scans.diagnostics_json` (top-level keys, never overwrite)."""
        with self._lock, self._sf() as s:
            scan = s.get(Scan, self._scan_id)
            if scan is None:
                return
            try:
                stored = json.loads(scan.diagnostics_json)
            except (TypeError, ValueError):
                stored = {}
            if not isinstance(stored, dict):
                stored = {}
            scan.diagnostics_json = json.dumps({**stored, key: value}, default=str)
            s.commit()

    def done(self, message: str) -> None:
        """Finish the scan in one transaction: the only path to 100."""
        if not self._touch_scan:
            raise RuntimeError("a log-only ScanEvents cannot finish the scan")
        with self._lock, self._sf() as s:
            scan = s.get(Scan, self._scan_id)
            if scan is None:
                return
            scan.status = "done"
            scan.phase = "done"
            scan.progress_pct = DONE_PCT
            scan.finished_at = utcnow()
            scan.error_text = None
            s.add(
                ScanEvent(
                    scan_id=self._scan_id,
                    phase="done",
                    level="info",
                    message=message,
                    progress_pct=DONE_PCT,
                )
            )
            s.commit()
            self._phase = "done"
            self._pct = DONE_PCT


@dataclass(frozen=True)
class ProgressBand:
    events: ScanEvents
    lo: int
    hi: int

    def value(self, fraction: float) -> int:
        if math.isnan(fraction):
            return self.lo
        f = min(1.0, max(0.0, fraction))
        return self.lo + math.floor((self.hi - self.lo) * f)

    def at(self, fraction: float, *, force: bool = False) -> None:
        self.events.progress(self.value(fraction), force=force)

    def band(self, lo: int, hi: int) -> "ProgressBand":
        # lo is clamped into the parent band, hi only from above: a band that lies wholly
        # below the parent clamps to lo > hi and is refused rather than silently moved up
        lo = min(self.hi, max(self.lo, lo))
        hi = min(self.hi, hi)
        if lo > hi:
            raise ValueError(f"progress band is empty after clamping: {lo}, {hi}")
        return ProgressBand(self.events, lo, hi)
