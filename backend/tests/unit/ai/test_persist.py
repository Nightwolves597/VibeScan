import itertools
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select

from app.ai import persist
from app.ai.grounding import GroundedExtra
from app.ai.schemas import ReviewFinding, ReviewNote, TriageItem
from app.db.models import Finding, FindingAi
from tests.ai_helpers import add_finding, add_scan

SEVS = ("critical", "high", "medium", "low", "info")
DIGEST = "sha256:" + "15" * 32


def _item(change="keep", reason=""):
    return TriageItem(
        ref=1,
        verdict="likely_false_positive",
        confidence="high",
        reason="Test fixture only.",
        evidence_line=12,
        severity_change=change,
        severity_reason=reason,
    )


@pytest.mark.parametrize(("static", "change"), list(itertools.product(SEVS, ("keep", "lower_one"))))
def test_severity_moves_at_most_one_step_down_from_static(static, change):
    f = Finding(severity=static, severity_static=None)
    persist.apply_severity(f, change)
    persist.apply_severity(f, change)  # never cumulative
    drop = SEVS.index(f.severity) - SEVS.index(static)
    expected = 1 if change == "lower_one" and static in ("critical", "high", "medium") else 0
    assert drop == expected and f.severity_static == static
    assert f.severity_ai == (f.severity if expected else None)


def test_keep_restores_the_static_severity_and_mirrors_are_written(sf):
    fid = add_finding(sf, severity="high", severity_static="high")
    with sf() as s:
        f = s.get(Finding, fid)
        persist.upsert_triage(
            s,
            f,
            run_id=None,
            model="qwen2.5-coder:1.5b",
            digest=DIGEST,
            item=_item("lower_one", "Only used by a test fixture."),
            input_sha="a",
            version="triage-v1",
        )
        s.commit()
        assert (f.severity, f.severity_ai, f.ai_verdict, f.grounded) == (
            "medium",
            "medium",
            "likely_false_positive",
            True,
        )
        persist.upsert_triage(
            s,
            f,
            run_id=None,
            model="qwen2.5-coder:1.5b",
            digest=DIGEST,
            item=_item(),
            input_sha="a",
            version="triage-v1",
        )
        s.commit()
        row = s.get(FindingAi, fid)
        assert (f.severity, f.severity_ai, row.severity_from, row.severity_to) == (
            "high",
            None,
            None,
            None,
        )


@pytest.mark.parametrize(
    ("digest", "version", "sha", "copied"),
    [
        (DIGEST, "triage-v1", "a", True),
        ("sha256:other", "triage-v1", "a", False),
        (DIGEST, "triage-v2", "a", False),
        (DIGEST, "triage-v1", "b", False),
    ],
)
def test_carry_forward_needs_same_digest_version_and_input(sf, digest, version, sha, copied):
    add_scan(sf, "old", project_id="p1")
    add_scan(sf, "new", project_id="p1", status="running")
    old_id = add_finding(sf, scan_id="old", fingerprint="same")
    new_id = add_finding(sf, scan_id="new", fingerprint="same")
    with sf() as s:
        persist.upsert_triage(
            s,
            s.get(Finding, old_id),
            run_id=None,
            model="m",
            digest=DIGEST,
            item=_item("lower_one", "Only used by a test fixture."),
            input_sha="a",
            version="triage-v1",
        )
        s.commit()
        prev = persist.previous_ai(s, "new")[new_id]
        f = s.get(Finding, new_id)
        assert (
            persist.carry_triage(
                s, f, prev, run_id=None, digest=digest, input_sha=sha, version=version
            )
            is copied
        )
        s.commit()
        row = s.get(FindingAi, new_id)
        assert (row is not None and row.carried_from_scan_id == "old") is copied
        assert f.severity == ("medium" if copied else "high")


def test_suggestions_are_low_confidence_and_open_ones_are_deleted(sf):
    extra = ReviewFinding(
        line_start=11,
        line_end=11,
        snippet="if pw == 'admin':",
        category="api_auth",
        severity="medium",
        cwe="CWE-306",
        title="Hard-coded admin check",
        explanation="e",
        fix="f",
    )
    d = persist.suggestion_draft(
        extra,
        GroundedExtra(11, 11, "if pw == 'admin':", "grounded"),
        file="auth.py",
        lines=["def login():", "    if pw == 'admin':"],
        first_line=10,
        model="m",
    )
    assert (d.source_tool, d.rule_id, d.confidence, d.severity, d.severity_static) == (
        "ai",
        "vibescan.ai.api_auth",
        "low",
        "medium",
        None,
    )
    keep = add_finding(
        sf, source_tool="ai", rule_id="vibescan.ai.api_auth", status="false_positive"
    )
    add_finding(sf, source_tool="ai", rule_id="vibescan.ai.api_auth", status="open")
    with sf() as s:
        assert persist.delete_open_suggestions(s, "s1") == 1
        s.commit()
        assert [f.id for f in s.query(Finding).filter_by(source_tool="ai")] == [keep]


@pytest.mark.parametrize(
    ("old_status", "carried"),
    [
        ("false_positive", "false_positive"),
        ("accepted_risk", "accepted_risk"),
        ("dismissed", "dismissed"),
        ("confirmed", "open"),  # R46: static rows do not carry `confirmed`; AI rows neither
        ("fixed", "open"),
        ("open", "open"),
    ],
)
def test_carry_status_copies_only_the_statuses_static_rows_carry(sf, old_status, carried):
    add_scan(sf, "old", project_id="p1")
    add_scan(sf, "new", project_id="p1", status="running")
    add_finding(sf, scan_id="old", fingerprint="sugg", source_tool="ai", status=old_status)
    new_id = add_finding(sf, scan_id="new", fingerprint="sugg", source_tool="ai")
    with sf() as s:
        n = persist.carry_status(s, "new", [new_id])
        s.commit()
        assert (s.get(Finding, new_id).status, n) == (carried, int(carried != "open"))


def test_carry_status_needs_the_same_tool_and_rule(sf):  # R45/R46
    add_scan(sf, "old", project_id="p1")
    add_scan(sf, "new", project_id="p1", status="running")
    add_finding(
        sf, scan_id="old", fingerprint="sugg", source_tool="ai", rule_id="ai.a", status="dismissed"
    )
    new_id = add_finding(sf, scan_id="new", fingerprint="sugg", source_tool="ai", rule_id="ai.b")
    with sf() as s:
        assert persist.carry_status(s, "new", [new_id]) == 0
        assert s.get(Finding, new_id).status == "open"


def test_an_ai_rerun_of_an_older_scan_compares_with_its_own_predecessor(sf):
    t0 = datetime(2026, 10, 1, tzinfo=UTC)
    for i, sid in enumerate(("r0", "r1", "r2")):
        add_scan(sf, sid, project_id="p1", finished_at=t0 + timedelta(days=i))
        add_finding(sf, scan_id=sid, fingerprint="same", source_tool="ai", rule_id="ai.x")
    with sf() as s:
        ids = {
            row.scan_id: row.id
            for row in s.scalars(select(Finding).where(Finding.fingerprint == "same"))
        }
        s.get(Finding, ids["r0"]).status = "false_positive"
        s.get(Finding, ids["r2"]).status = "dismissed"
        s.commit()
        persist.upsert_review(
            s,
            s.get(Finding, ids["r2"]),
            run_id=None,
            model="m",
            digest=DIGEST,
            note=ReviewNote(ref=1, explanation="newer", fix="f"),
            input_sha="a",
            version="review-v1",
        )
        s.commit()
        # Re-running AI on r1 must look at r0 (finished before it), never at the newer r2.
        assert persist._previous_scan_id(s, "r1") == "r0"
        assert persist._previous_scan_id(s, "r0") is None
        assert persist.previous_ai(s, "r1") == {}
        assert persist.carry_status(s, "r1", [ids["r1"]]) == 1
        assert s.get(Finding, ids["r1"]).status == "false_positive"
