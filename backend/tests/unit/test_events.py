import json
import math

import pytest
from sqlalchemy import select

from app.db.models import Scan, ScanEvent
from app.db.session import SessionFactory, init_db, make_engine
from app.findings.store import StoredFinding
from app.jobs import events as events_mod
from app.jobs.events import ProgressBand, ScanEvents
from app.jobs.pipeline import emit


class Clock:
    def __init__(self):
        self.t = 100.0

    def __call__(self):
        return self.t


@pytest.fixture
def sf(settings):
    settings.ensure_dirs()
    engine = make_engine(settings.db_path)
    init_db(engine)
    factory = SessionFactory(engine)
    with factory() as s:
        s.add(Scan(id="s1", mode="full", status="running", phase="extract", progress_pct=0))
        s.commit()
    yield factory
    engine.dispose()


def _scan(sf):
    with sf() as s:
        return s.get(Scan, "s1")


def _events(sf):
    with sf() as s:
        return s.scalars(
            select(ScanEvent).where(ScanEvent.scan_id == "s1").order_by(ScanEvent.id)
        ).all()


def _row(i, sev, file="a.py", line=1):
    return StoredFinding(
        id=i,
        title=f"T{i}",
        severity=sev,
        category="injection",
        file=file,
        line_start=line,
        source_tool="bandit",
        rule_id="B608",
    )


def test_log_writes_an_event_and_sets_phase_and_progress(sf):
    ev = ScanEvents(sf, "s1")
    ev.log("extract", "Extracting archive", pct=5)
    ev.log("bandit", "Running Bandit")
    assert [(e.phase, e.level, e.message, e.progress_pct, e.type) for e in _events(sf)] == [
        ("extract", "info", "Extracting archive", 5, None),
        ("bandit", "info", "Running Bandit", None, None),
    ]
    assert (_scan(sf).phase, _scan(sf).progress_pct, ev.pct, ev.phase) == ("bandit", 5, 5, "bandit")


def test_progress_never_goes_down_across_instances(sf):
    ScanEvents(sf, "s1").log("bandit", "Running Bandit", pct=30)
    ScanEvents(sf, "s1").log("bandit", "late writer", pct=20)
    assert _scan(sf).progress_pct == 30 and _events(sf)[-1].progress_pct == 30


def test_values_are_floored_and_clamped_below_100(sf):
    ev = ScanEvents(sf, "s1")
    ev.progress(42.9, force=True)
    assert _scan(sf).progress_pct == 42
    ev.progress(math.nan, force=True)
    assert _scan(sf).progress_pct == 42
    ev.log("summary", "Scoring", pct=100)
    assert _scan(sf).progress_pct == 99 and _events(sf)[-1].progress_pct == 99


def test_progress_is_throttled_unless_forced(sf):
    clock = Clock()
    ev = ScanEvents(sf, "s1", clock=clock)
    ev.progress(10)
    clock.t += 0.2
    ev.progress(20)
    assert _scan(sf).progress_pct == 10
    clock.t += 0.3
    ev.progress(21)
    assert _scan(sf).progress_pct == 21
    ev.progress(21.7, force=True)  # no integer growth: still no write
    ev.progress(30, force=True, phase="semgrep")
    assert (_scan(sf).progress_pct, _scan(sf).phase) == (30, "semgrep")
    assert _events(sf) == []  # progress() never inserts events


def test_bands_floor_clamp_and_nest(sf):
    ev = ScanEvents(sf, "s1")
    band = ev.band(90, 99)
    assert [band.value(f) for f in (0, 0.5, 0.999, 1, 2, -1, math.nan)] == [
        90,
        94,
        98,
        99,
        99,
        90,
        90,
    ]
    sub = band.band(91, 99)
    assert (sub.lo, sub.hi, sub.value(0.5)) == (91, 99, 95)
    assert (band.band(80, 120).lo, band.band(80, 120).hi) == (90, 99)
    for lo, hi in ((50, 100), (60, 50), (-1, 10)):
        with pytest.raises(ValueError):
            ev.band(lo, hi)
    with pytest.raises(ValueError):
        band.band(10, 20)  # clamps to (90, 20)
    band.at(0.0, force=True)
    assert _scan(sf).progress_pct == 90 and isinstance(sub, ProgressBand)


def test_finding_events_are_filtered_sorted_and_capped(sf, monkeypatch):
    monkeypatch.setattr(events_mod, "FINDING_EVENTS_PER_BATCH", 3)
    ev = ScanEvents(sf, "s1")
    ev.log("bandit", "Bandit reported 6 issue(s)")
    rows = [
        _row(1, "low"),
        _row(2, "medium", "b.py", 5),
        _row(3, "critical", "z.py", 1),
        _row(4, "high", "a.py", 9),
        _row(5, "high", "a.py", 2),
        _row(6, "info"),
    ]
    assert ev.findings(rows) == 3
    typed = [e for e in _events(sf) if e.type == "finding"]
    assert [
        (e.finding_id, e.severity, e.file, e.line, e.phase, e.level, e.message, e.progress_pct)
        for e in typed
    ] == [
        (3, "critical", "z.py", 1, "scan", "info", "T3", None),
        (5, "high", "a.py", 2, "scan", "info", "T5", None),
        (4, "high", "a.py", 9, "scan", "info", "T4", None),
    ]
    last = _events(sf)[-1]
    assert (last.type, last.phase, last.message) == (
        None,
        "bandit",
        "…and 3 more findings (shown on the results page)",
    )
    assert _scan(sf).phase == "bandit"


def test_per_scan_cap_counts_finding_events_already_stored(sf, monkeypatch):
    monkeypatch.setattr(events_mod, "FINDING_EVENTS_PER_SCAN", 4)
    assert ScanEvents(sf, "s1").findings([_row(i, "high") for i in (1, 2, 3)]) == 3
    assert ScanEvents(sf, "s1").findings([_row(i, "high") for i in (4, 5, 6)]) == 1
    assert _events(sf)[-1].message == "…and 2 more findings (shown on the results page)"


def test_more_line_is_singular_and_skipped_when_nothing_eligible_was_dropped(sf, monkeypatch):
    monkeypatch.setattr(events_mod, "FINDING_EVENTS_PER_BATCH", 1)
    ev = ScanEvents(sf, "s1")
    assert ev.findings([_row(1, "low"), _row(2, "info")]) == 0
    assert _events(sf) == []
    assert ev.findings([_row(3, "high"), _row(4, "high")]) == 1
    assert _events(sf)[-1].message == "…and 1 more finding (shown on the results page)"


def test_finding_titles_are_cut_to_200(sf):
    long = StoredFinding(
        id=9,
        title="x" * 300,
        severity="high",
        category="injection",
        file=None,
        line_start=None,
        source_tool="bandit",
        rule_id="B608",
    )
    ScanEvents(sf, "s1").findings([long])
    assert _events(sf)[0].message == "x" * 200


def test_diagnostic_merges_top_level_keys(sf):
    ev = ScanEvents(sf, "s1")
    ev.diagnostic("bandit", {"returncode": 0})
    ev.diagnostic("hooks", {"ai": {"status": "ok"}})
    ev.diagnostic("bandit", {"returncode": 1})
    assert json.loads(_scan(sf).diagnostics_json) == {
        "bandit": {"returncode": 1},
        "hooks": {"ai": {"status": "ok"}},
    }


def test_diagnostic_recovers_from_unreadable_json(sf):
    with sf() as s:
        s.get(Scan, "s1").diagnostics_json = "{not json"
        s.commit()
    ScanEvents(sf, "s1").diagnostic("bandit", {"returncode": 0})
    assert json.loads(_scan(sf).diagnostics_json) == {"bandit": {"returncode": 0}}


def test_done_finishes_the_scan_in_one_step(sf):
    ev = ScanEvents(sf, "s1")
    ev.log("summary", "Scoring findings", pct=80)
    ev.done("Scan complete: 0 finding(s), grade A")
    scan, last = _scan(sf), _events(sf)[-1]
    assert (scan.status, scan.phase, scan.progress_pct, scan.error_text) == (
        "done",
        "done",
        100,
        None,
    )
    assert scan.finished_at is not None
    assert (last.phase, last.level, last.message, last.progress_pct) == (
        "done",
        "info",
        "Scan complete: 0 finding(s), grade A",
        100,
    )


def test_log_only_instance_never_touches_status_phase_or_progress(sf):
    with sf() as s:
        row = s.get(Scan, "s1")
        row.status, row.phase, row.progress_pct = "done", "done", 100
        s.commit()
    ev = ScanEvents(sf, "s1", touch_scan=False)
    ev.log("ai_triage", "Checked 4 findings in app.py", pct=95)
    ev.progress(97, force=True)
    ev.band(90, 99).at(1.0, force=True)
    ev.diagnostic("hooks", {"ai": {}})  # diagnostics still land (R14), the scan state does not
    scan = _scan(sf)
    assert (scan.status, scan.phase, scan.progress_pct) == ("done", "done", 100)
    assert json.loads(scan.diagnostics_json) == {"hooks": {"ai": {}}}
    assert [(e.phase, e.progress_pct) for e in _events(sf)] == [("ai_triage", None)]
    assert ev.pct == 99
    with pytest.raises(RuntimeError):
        ev.done("again")


def test_missing_scan_is_a_silent_noop(sf):
    ev = ScanEvents(sf, "ghost")
    ev.log("extract", "orphan", pct=5)
    ev.progress(50, force=True)
    ev.diagnostic("bandit", {})
    ev.done("nothing")
    assert ev.findings([_row(1, "high")]) == 0 and _events(sf) == []


def test_unknown_level_is_refused(sf):
    with pytest.raises(ValueError):
        ScanEvents(sf, "s1").log("extract", "x", level="debug")


def test_emit_is_a_thin_wrapper_and_never_writes_100(sf):
    emit(sf, "s1", "summary", "Scoring findings", progress_pct=100)
    assert _scan(sf).progress_pct == 99
