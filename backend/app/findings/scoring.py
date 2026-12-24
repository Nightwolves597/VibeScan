"""Risk score, letter grade and the summary_json document."""

import json
from collections.abc import Sequence

SEVERITY_WEIGHTS = {"critical": 10.0, "high": 5.0, "medium": 2.0, "low": 0.5, "info": 0.0}
CONFIDENCE_FACTORS = {"high": 1.0, "medium": 0.7, "low": 0.4}
SEVERITY_ORDER = ("critical", "high", "medium", "low", "info")


def weight_of(severity: str, confidence: str) -> float:
    return SEVERITY_WEIGHTS.get(severity, 0.0) * CONFIDENCE_FACTORS.get(confidence, 0.0)


def grade_for(risk: float) -> str:
    if risk < 5:
        return "A"
    if risk < 15:
        return "B"
    if risk < 35:
        return "C"
    if risk < 70:
        return "D"
    return "F"


def _evidence_of(finding) -> dict:
    """Evidence dict of a draft (`evidence`) or an ORM row (`evidence_json`); bad JSON -> {}."""
    evidence = getattr(finding, "evidence", None)
    if isinstance(evidence, dict):
        return evidence
    try:
        parsed = json.loads(getattr(finding, "evidence_json", None) or "{}")
    except (TypeError, ValueError):
        return {}
    return parsed if isinstance(parsed, dict) else {}


def compute_summary(
    findings: Sequence, coverage: dict[str, str], extra: dict | None = None
) -> dict:
    """Works for FindingDraft and for the Finding ORM rows (same attribute names)."""
    extra = extra or {}
    by_severity = {sev: 0 for sev in SEVERITY_ORDER}
    by_category: dict[str, int] = {}
    by_tool = {"bandit": 0, "semgrep": 0, "analyzer": 0}
    corroborated = 0
    total_weight = 0.0
    for f in findings:
        by_tool[f.source_tool] = by_tool.get(f.source_tool, 0) + 1
        tools = _evidence_of(f).get("tools")
        if isinstance(tools, list) and len(tools) >= 2:
            corroborated += 1
        by_severity[f.severity] = by_severity.get(f.severity, 0) + 1
        by_category[f.category] = by_category.get(f.category, 0) + 1
        total_weight += weight_of(f.severity, f.confidence)
    risk = round(min(100.0, total_weight), 2)
    # A grade says "this is how risky the scanned code is": without a single category that ran,
    # nothing was scanned and an A would be a lie, so the grade is withheld (the risk stays).
    incomplete = not any(status == "ran" for status in coverage.values())
    ranked = sorted(
        findings,
        key=lambda f: (
            -weight_of(f.severity, f.confidence),
            SEVERITY_ORDER.index(f.severity) if f.severity in SEVERITY_ORDER else 99,
            f.file or "",
            f.line_start or 0,
        ),
    )
    top = [
        {
            "title": f.title,
            "severity": f.severity,
            "category": f.category,
            "file": f.file,
            "line_start": f.line_start,
        }
        for f in ranked[:5]
    ]
    return {
        "risk": risk,
        "grade": None if incomplete else grade_for(risk),
        "incomplete": incomplete,
        "by_severity": by_severity,
        "by_category": by_category,
        "by_tool": by_tool,
        "corroborated": corroborated,
        "total": len(findings),
        "top": top,
        "coverage": dict(coverage),
        "scanner_errors": list(extra.get("scanner_errors", [])),
        "scanner": dict(extra.get("scanner", {})),
        "ai": dict(extra.get("ai", {})),
    }
