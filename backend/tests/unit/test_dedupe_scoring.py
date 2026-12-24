import pytest

from app.findings.schema import FindingDraft
from app.findings.scoring import (
    CONFIDENCE_FACTORS,
    SEVERITY_WEIGHTS,
    compute_summary,
    grade_for,
    weight_of,
)


def _d(**kw) -> FindingDraft:
    base = dict(
        category="injection",
        title="SQL",
        severity="high",
        confidence="high",
        cwe="CWE-89",
        owasp="A03:2021",
        file="db.py",
        line_start=3,
        line_end=3,
        snippet="cur.execute(q)",
        context=[],
        evidence={},
        remediation="",
        source_tool="bandit",
        rule_id="B608",
    )
    base.update(kw)
    return FindingDraft(**base)


def test_weights_factors_and_grades():
    assert SEVERITY_WEIGHTS == {
        "critical": 10.0,
        "high": 5.0,
        "medium": 2.0,
        "low": 0.5,
        "info": 0.0,
    }
    assert CONFIDENCE_FACTORS == {"high": 1.0, "medium": 0.7, "low": 0.4}
    assert weight_of("high", "medium") == 3.5
    assert weight_of("weird", "weird") == 0.0
    assert [grade_for(r) for r in (0, 4.9, 5, 14.9, 15, 34.9, 35, 69.9, 70, 100)] == list(
        "AABBCCDDFF"
    )


def test_compute_summary_shape_and_math():
    drafts = [
        _d(severity="critical", confidence="high", title="c1"),
        _d(severity="high", confidence="medium", title="h1", category="exposure", file="a.py"),
        _d(severity="medium", confidence="low", title="m1", category="exposure", file="b.py"),
        _d(severity="low", confidence="high", title="l1", category="protocols", file="c.py"),
        _d(severity="info", confidence="high", title="i1", category="session", file="d.py"),
        _d(severity="high", confidence="high", title="h2", category="injection", file="e.py"),
    ]
    coverage = {"injection": "ran", "mfa": "skipped", "email_auth": "n/a"}
    s = compute_summary(
        drafts,
        coverage,
        {"scanner_errors": ["x.py: boom"], "scanner": {"bandit": {"returncode": 0}}},
    )
    assert s["total"] == 6
    assert s["risk"] == 10 + 3.5 + 0.8 + 0.5 + 0 + 5
    assert s["grade"] == "C"
    assert s["by_severity"] == {"critical": 1, "high": 2, "medium": 1, "low": 1, "info": 1}
    assert s["by_category"] == {"injection": 2, "exposure": 2, "protocols": 1, "session": 1}
    assert [t["title"] for t in s["top"]] == ["c1", "h2", "h1", "m1", "l1"]
    assert set(s["top"][0]) == {"title", "severity", "category", "file", "line_start"}
    assert s["coverage"] == coverage
    assert s["scanner_errors"] == ["x.py: boom"]
    assert s["scanner"] == {"bandit": {"returncode": 0}}
    assert s["ai"] == {}


def test_compute_summary_empty_and_capped():
    empty = compute_summary([], {"injection": "ran"})
    assert empty["total"] == 0 and empty["risk"] == 0.0 and empty["grade"] == "A"
    assert empty["incomplete"] is False
    assert empty["top"] == [] and empty["by_category"] == {}
    assert empty["by_severity"] == {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    assert empty["scanner_errors"] == [] and empty["scanner"] == {}
    many = [_d(severity="critical", file=f"f{i}.py") for i in range(30)]
    capped = compute_summary(many, {"injection": "ran"})
    assert capped["risk"] == 100.0 and capped["grade"] == "F" and len(capped["top"]) == 5


@pytest.mark.parametrize(
    "coverage",
    [
        {},
        {"injection": "skipped", "jwt": "skipped", "email_auth": "n/a"},
        {"injection": "partial", "jwt": "partial"},
        {"injection": "n/a", "jwt": "skipped"},
    ],
)
def test_compute_summary_withholds_the_grade_when_no_category_ran(coverage):
    s = compute_summary([], coverage)
    assert s["grade"] is None and s["incomplete"] is True
    assert s["risk"] == 0.0 and s["total"] == 0 and s["coverage"] == coverage


def test_compute_summary_still_computes_risk_when_incomplete():
    s = compute_summary([_d(severity="critical")] * 3, {"injection": "partial"})
    assert s["grade"] is None and s["incomplete"] is True and s["risk"] == 30.0


def test_compute_summary_one_ran_category_is_enough_for_a_grade():
    s = compute_summary([], {"injection": "ran", "jwt": "skipped", "mfa": "partial"})
    assert s["grade"] == "A" and s["incomplete"] is False
