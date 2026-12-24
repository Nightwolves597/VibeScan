import pytest
from sqlalchemy import select

from app.db.models import Scan, ScanEvent
from app.db.session import SessionFactory, init_db, make_engine
from app.jobs.pipeline import (
    COVERAGE_REASON_CODES,
    RUN_AGAIN_HINT,
    ScanCancelled,
    ScanFailed,
    emit,
    meta_drafts,
)


@pytest.fixture
def sf(settings):
    settings.ensure_dirs()
    engine = make_engine(settings.db_path)
    init_db(engine)
    factory = SessionFactory(engine)
    with factory() as s:
        s.add(Scan(id="scan1", mode="full", status="queued", phase="queued", progress_pct=0))
        s.commit()
    return factory


def test_exceptions():
    assert issubclass(ScanCancelled, Exception)
    exc = ScanFailed("boom", "do this")
    assert exc.message == "boom" and exc.hint == "do this" and str(exc) == "boom"
    assert ScanFailed("x").hint == RUN_AGAIN_HINT


def test_emit_inserts_event_and_updates_scan(sf):
    emit(sf, "scan1", "extract", "Extracting archive", progress_pct=5)
    emit(sf, "scan1", "extract", "Still extracting")  # no progress change
    emit(sf, "scan1", "bandit", "Bandit unavailable", level="warn", progress_pct=80)
    with sf() as s:
        events = s.scalars(
            select(ScanEvent).where(ScanEvent.scan_id == "scan1").order_by(ScanEvent.id)
        ).all()
        scan = s.get(Scan, "scan1")
    assert [(e.phase, e.level, e.message, e.progress_pct) for e in events] == [
        ("extract", "info", "Extracting archive", 5),
        ("extract", "info", "Still extracting", None),
        ("bandit", "warn", "Bandit unavailable", 80),
    ]
    assert events[0].ts is not None
    assert scan.phase == "bandit" and scan.progress_pct == 80


def test_emit_for_unknown_scan_still_records_nothing_breaking(sf):
    emit(sf, "ghost", "extract", "orphan event", progress_pct=5)  # must not raise
    with sf() as s:
        assert s.get(Scan, "ghost") is None


def test_meta_drafts():
    drafts = meta_drafts([".bandit", ".semgrep/rules.yml"], ["vendor/lib.jar"])
    assert [d.rule_id for d in drafts] == [
        "vibescan.meta.scanner_config",
        "vibescan.meta.scanner_config",
        "vibescan.meta.nested_archive",
    ]
    assert [d.category for d in drafts] == ["meta", "meta", "payload_svg"]
    assert all(d.severity == "info" and d.source_tool == "analyzer" for d in drafts)
    assert drafts[0].file == ".bandit" and drafts[2].file == "vendor/lib.jar"
    assert "suppression" in drafts[0].title.lower()
    assert drafts[2].owasp == "A08:2021"
    assert meta_drafts([], []) == []


def test_coverage_reason_codes_match_the_contract():
    assert COVERAGE_REASON_CODES == (
        "no_detector",
        "scanner_unavailable",
        "no_python_files",
        "all_files_skipped",
        "no_output",
        "not_applicable",
        "targeted_excluded",
        "semgrep_unavailable",
        "rules_missing",
        "no_supported_files",
        "no_framework_detected",
        "framework_unsupported",
    )
