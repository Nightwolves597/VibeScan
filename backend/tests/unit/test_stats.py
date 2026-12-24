from datetime import timedelta

import pytest

from app.db.session import SessionFactory, init_db, make_engine
from app.projects.stats import overview
from tests.seed import NOW, seed_finding, seed_project, seed_scan

ZERO = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}


@pytest.fixture
def sf(settings):
    settings.ensure_dirs()
    engine = make_engine(settings.db_path)
    init_db(engine)
    yield SessionFactory(engine)
    engine.dispose()


def _overview(sf) -> dict:
    with sf() as s:
        return overview(s, NOW)


def ago(**kw):
    return NOW - timedelta(**kw)


def test_empty_database(sf):
    assert _overview(sf) == {
        "has_scans": False,
        "open_by_severity": ZERO,
        "fixed_last_7_days": 0,
        "top_rules": [],
        "projects": {"count": 0, "best_grade": None, "worst_grade": None},
    }


def test_unfinished_scans_do_not_count_as_having_scans(sf):
    pid = seed_project(sf, "p")
    seed_scan(sf, pid, status="running", grade=None)
    seed_scan(sf, pid, status="failed", grade=None)
    assert _overview(sf)["has_scans"] is False


def test_overview_uses_each_projects_latest_done_scan(sf):
    p1 = seed_project(sf, "p1")
    old = seed_scan(sf, p1, grade="D", created_at=ago(days=10))
    seed_finding(sf, old, fingerprint="o1", severity="critical", rule_id="B999")
    seed_finding(sf, old, fingerprint="o2", status="fixed", status_changed_at=ago(days=8))
    seed_finding(sf, old, fingerprint="o3", resolved_at=ago(days=1))
    seed_finding(sf, old, fingerprint="o4", resolved_at=ago(days=7))
    seed_finding(sf, old, fingerprint="o5", resolved_at=ago(days=7, seconds=1))
    latest = seed_scan(sf, p1, grade="B", created_at=ago(days=2))
    seed_finding(sf, latest, fingerprint="a", severity="critical", rule_id="B608", title="SQL")
    seed_finding(
        sf,
        latest,
        fingerprint="b",
        severity="high",
        status="confirmed",
        rule_id="B608",
        title="SQL variant",
    )
    seed_finding(
        sf,
        latest,
        fingerprint="c",
        severity="medium",
        status="fixed",
        rule_id="B105",
        status_changed_at=ago(days=3),
    )
    seed_finding(
        sf, latest, fingerprint="d", severity="low", status="false_positive", rule_id="B105"
    )
    seed_finding(
        sf,
        latest,
        fingerprint="e",
        severity="info",
        rule_id="B105",
        title="Hardcoded password",
    )
    seed_scan(sf, p1, status="running", grade=None, created_at=ago(hours=1))
    p2 = seed_project(sf, "p2")
    ungraded = seed_scan(sf, p2, grade=None, created_at=ago(days=1))
    seed_finding(sf, ungraded, fingerprint="f", severity="high", rule_id="B201", title="Debug")
    seed_scan(sf, seed_project(sf, "p3"), grade="A", created_at=ago(days=1))
    seed_project(sf, "p4")
    got = _overview(sf)
    assert got["has_scans"] is True
    assert got["open_by_severity"] == {**ZERO, "critical": 1, "high": 2, "info": 1}
    assert got["fixed_last_7_days"] == 3  # c (manual fix) + o3 + o4 (window edge included)
    assert [{k: v for k, v in r.items() if k != "sample_finding_id"} for r in got["top_rules"]] == [
        {"rule_id": "B608", "scanner": "bandit", "count": 2, "title": "SQL"},
        {"rule_id": "B105", "scanner": "bandit", "count": 1, "title": "Hardcoded password"},
        {"rule_id": "B201", "scanner": "bandit", "count": 1, "title": "Debug"},
    ]
    assert got["projects"] == {"count": 4, "best_grade": "A", "worst_grade": "B"}


def test_fixed_last_7_days_counts_each_finding_once(sf):
    sid = seed_scan(sf, seed_project(sf, "p"))
    seed_finding(
        sf,
        sid,
        fingerprint="both",
        status="fixed",
        status_changed_at=ago(days=2),
        resolved_at=ago(days=1),
    )
    seed_finding(
        sf,
        sid,
        fingerprint="old-mark",
        status="fixed",
        status_changed_at=ago(days=9),
        resolved_at=ago(days=1),
    )
    seed_finding(sf, sid, fingerprint="gone", status="confirmed", resolved_at=ago(days=1))
    assert _overview(sf)["fixed_last_7_days"] == 2  # "both" once, "gone"; "old-mark" is too old


def test_top_rules_stop_at_fifty(sf):
    sid = seed_scan(sf, seed_project(sf, "p"))
    for n in range(52):
        seed_finding(sf, sid, fingerprint=f"r{n}", rule_id=f"B{n:03d}")
    rules = _overview(sf)["top_rules"]
    assert [r["rule_id"] for r in rules] == [f"B{n:03d}" for n in range(50)]


def test_top_rules_carry_the_newest_open_finding_id(sf):
    scan = seed_scan(sf, seed_project(sf, "p1"))
    older = seed_finding(sf, scan, fingerprint="a", rule_id="B608")
    newer = seed_finding(sf, scan, fingerprint="b", rule_id="B608")
    seed_finding(sf, scan, fingerprint="c", rule_id="B608", status="dismissed")  # out of scope
    other = seed_finding(sf, scan, fingerprint="d", rule_id="B105", title="Hardcoded password")
    got = {r["rule_id"]: r["sample_finding_id"] for r in _overview(sf)["top_rules"]}
    assert got == {"B608": newer, "B105": other} and older < newer
