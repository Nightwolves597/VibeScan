from datetime import timedelta

import pytest

from app.db.models import Finding
from app.findings.carry_forward import AnalyzerRecheck, carry_forward
from app.findings.coverage import ScannerOutcome as O
from tests.seed import NOW, seed_finding, seed_project, seed_scan

RULE = "vibescan.rate_limit.login_unlimited"


@pytest.fixture
def two_scans(session_factory):
    pid = seed_project(session_factory, "shop")
    old = seed_scan(session_factory, pid, created_at=NOW - timedelta(hours=1))
    new = seed_scan(session_factory, pid, created_at=NOW)
    return old, new


def resolved(sf, fid):
    with sf() as s:
        return s.get(Finding, fid).resolved_at is not None


def seed_row(sf, scan, **kw):
    base = dict(
        fingerprint="fp-a",
        category="rate_limit",
        rule_id=RULE,
        source_tool="analyzer",
        file="app.py",
        line_start=59,
    )
    return seed_finding(sf, scan, **{**base, **kw})


def check(sf, new, coverage, reasons=None, analyzer=None):
    with sf() as s:
        out = carry_forward(s, new, NOW, coverage, scanners={}, reasons=reasons, analyzer=analyzer)
        s.commit()
    return out


def ok(**over):
    return AnalyzerRecheck(
        {"rate_limit": O("ran", None, True, True), **over},
        frozenset({RULE}),
        frozenset({"app.py"}),
    )


def test_rechecked_file_and_rule_resolve(session_factory, two_scans):
    old, new = two_scans
    fid = seed_row(session_factory, old)
    assert check(
        session_factory, new, {"rate_limit": "ran"}, analyzer=ok()
    ).resolved == 1 and resolved(session_factory, fid)


def test_unparsed_file_keeps_old_analyzer_rows_open(session_factory, two_scans):
    old, new = two_scans
    fid = seed_row(session_factory, old)
    analyzer = AnalyzerRecheck(
        {"rate_limit": O("ran", None, True, True)}, frozenset({RULE}), frozenset()
    )
    check(session_factory, new, {"rate_limit": "ran"}, analyzer=analyzer)
    assert not resolved(session_factory, fid)


def test_detector_not_run_keeps_rows_open(session_factory, two_scans):
    old, new = two_scans
    fid = seed_row(session_factory, old)
    check(
        session_factory,
        new,
        {"rate_limit": "ran"},
        analyzer=AnalyzerRecheck(ok().status_by_category, frozenset(), frozenset({"app.py"})),
    )
    assert not resolved(session_factory, fid)


def test_partial_with_a_partial_reason_still_resolves(session_factory, two_scans):
    old, new = two_scans
    fid = seed_row(session_factory, old)
    semgrep = seed_row(
        session_factory,
        old,
        fingerprint="fp-s",
        category="api_auth",
        rule_id="s.api",
        source_tool="semgrep",
    )
    check(
        session_factory,
        new,
        {"rate_limit": "partial", "api_auth": "partial"},
        reasons={"rate_limit": "framework_unsupported", "api_auth": "framework_unsupported"},
        analyzer=ok(rate_limit=O("partial", "framework_unsupported", True, True)),
    )
    assert resolved(session_factory, fid)
    assert not resolved(session_factory, semgrep)  # Semgrep was not in `scanners`: not rechecked


def test_semgrep_rows_resolve_under_a_partial_reason(session_factory, two_scans):
    old, new = two_scans
    fid = seed_row(
        session_factory,
        old,
        fingerprint="fp-s",
        category="api_auth",
        rule_id="s.api",
        source_tool="semgrep",
    )
    with session_factory() as s:
        carry_forward(
            s,
            new,
            NOW,
            {"api_auth": "partial"},
            scanners={"semgrep": {"app.py"}},
            reasons={"api_auth": "framework_unsupported"},
            analyzer=ok(),
        )
        s.commit()
    assert resolved(session_factory, fid)


def test_partial_without_a_reason_and_meta_never_resolve(session_factory, two_scans):
    old, new = two_scans
    fid = seed_row(session_factory, old)
    meta = seed_row(
        session_factory,
        old,
        fingerprint="fp-m",
        category="meta",
        rule_id="vibescan.meta.findings_limit.analyzer",
    )
    check(
        session_factory,
        new,
        {"rate_limit": "partial", "meta": "ran"},
        reasons={},
        analyzer=ok(rate_limit=O("partial", None, True, True)),
    )
    assert not resolved(session_factory, fid) and not resolved(session_factory, meta)
