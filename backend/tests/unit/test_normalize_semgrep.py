import json
from pathlib import Path

import pytest

from app.findings import normalize
from app.findings.normalize import normalize_semgrep, semgrep_title
from app.findings.semgrep_map import EMPTY_OVERRIDES
from app.scanners.parsers import SemgrepOutput, SemgrepResult
from app.scanners.semgrep_rules import RuleSet

EVAL = "python.lang.security.audit.eval-detected.eval-detected"
RS = RuleSet(
    configs=(Path("/Users/x/ali/backend/rules/vendor/default.yaml"),),
    known_ids=frozenset({EVAL}),
    pack_of={EVAL: "default"},
    counts={"default": 1, "nodejsscan": 0, "custom": 0},
    vendor_ok=True,
)


def res(
    src,
    rel="app.py",
    line=3,
    rule=EVAL,
    severity="WARNING",
    prefix="Users.x.ali.backend.rules.vendor.",
    **meta,
):
    md = {
        "category": "security",
        "cwe": ["CWE-95: Eval"],
        "confidence": "HIGH",
        "owasp": ["A01:2017 - Injection", "A03:2021 - Injection"],
        "references": ["javascript:alert(1)", "https://example.org/eval"],
        **meta,
    }
    return SemgrepResult(
        prefix + rule, str(src / rel), line, 5, line, 20, severity, "Detected  eval\n usage.", md
    )


@pytest.fixture
def src(tmp_path):
    root = tmp_path / "src"
    (root / "tests").mkdir(parents=True)
    tail = "\n".join(f"x{n} = {n}" for n in range(30))
    (root / "app.py").write_text(f"import os\n\nresult = eval(data)\n{tail}\n", encoding="utf-8")
    (root / "tests" / "t.py").write_text("eval(x)\n", encoding="utf-8")
    return root


def run(src, results, **kw):
    return normalize_semgrep(
        SemgrepOutput(results, [], [], "1.181.0", 0), src, RS, overrides=EMPTY_OVERRIDES, **kw
    )


def test_a_result_becomes_a_draft(src):
    (d,) = run(src, [res(src)]).drafts
    assert (d.rule_id, d.category, d.severity, d.severity_static, d.confidence, d.cwe, d.owasp) == (
        EVAL,
        "injection",
        "medium",
        "medium",
        "high",
        "CWE-95",
        "A03:2021",
    )
    assert (d.file, d.line_start, d.line_end, d.title, d.source_tool) == (
        "app.py",
        3,
        3,
        "Eval detected",
        "semgrep",
    )
    assert d.snippet == "result = eval(data)" and d.context[2] == "result = eval(data)"
    assert d.remediation == "Detected eval usage.\n\nSee: https://example.org/eval"
    ev = d.evidence
    assert (
        ev["tool"],
        ev["rule_id"],
        ev["pack"],
        ev["mapped_by"],
        ev["start_col"],
        ev["end_col"],
    ) == (
        "semgrep",
        EVAL,
        "default",
        "cwe",
        5,
        20,
    )
    assert ev["metadata"]["references"] == ["https://example.org/eval"]
    assert "Users." not in json.dumps(ev) and "rules.vendor" not in d.rule_id


@pytest.mark.parametrize(
    "sev,expected",
    [
        ("ERROR", "high"),
        ("WARNING", "medium"),
        ("INFO", "low"),
        ("CRITICAL", "critical"),
        ("LOW", "low"),
        ("weird", "low"),
        ("", "low"),
    ],
)
def test_severity_mapping(src, sev, expected):
    assert run(src, [res(src, severity=sev)]).drafts[0].severity == expected


def test_confidence_steps_down_for_audit_rules_and_test_paths(src):
    (audit,) = run(src, [res(src, subcategory=["audit"])]).drafts
    (both,) = run(src, [res(src, rel="tests/t.py", line=1, subcategory=["audit"])]).drafts
    (missing,) = run(src, [res(src, confidence=None)]).drafts
    assert (audit.confidence, both.confidence, missing.confidence) == ("medium", "low", "medium")


@pytest.mark.parametrize(
    "rule,title",
    [
        (EVAL, "Eval detected"),
        ("python.x.tainted-sql-string", "Tainted SQL string"),
        ("ajinabraham.njsscan.xss.xss_mustache", "XSS mustache"),
        ("js.x.nosql-injection", "NOSQL injection"),
    ],
)
def test_titles(rule, title):
    assert semgrep_title(rule) == title


def test_an_unresolved_id_is_kept_and_flagged(src):
    out = run(src, [res(src, rule="weird.unknown-rule", prefix="")])
    assert out.drafts[0].rule_id == "weird.unknown-rule"
    assert out.drafts[0].evidence["rule_id_unresolved"] is True
    assert out.unresolved == ["weird.unknown-rule"]


def test_a_path_outside_src_keeps_only_the_basename(src, tmp_path):
    result = SemgrepResult(EVAL, str(tmp_path / "elsewhere" / "x.py"), 1, 1, 1, 2, "INFO", "m", {})
    (d,) = run(src, [result]).drafts
    assert (d.file, d.evidence["path_outside_src"], d.context) == ("x.py", True, [])


def test_drops_are_counted(src):
    results = [
        res(src),
        res(src, line=4, category="performance"),
        res(src, line=5, rule="ajinabraham.njsscan.good.good_helmet_xss"),
        res(src, line=6),
    ]
    out = run(src, results, selected=["xss_csrf_ssrf"])
    assert out.drafts == [] and out.results_raw == 4
    assert out.dropped == {"non_security": 1, "positive_marker": 1, "targeted": 2, "capped": 0}


def test_the_shared_budget_keeps_the_most_severe(src):
    out = run(
        src,
        [
            res(src, line=3, severity="INFO"),
            res(src, line=4, severity="ERROR"),
            res(src, line=5, severity="WARNING"),
        ],
        budget=2,
    )
    kept = [d for d in out.drafts if d.category != "meta"]
    assert sorted(d.severity for d in kept) == ["high", "medium"] and out.dropped["capped"] == 1
    note = out.drafts[-1]
    assert note.rule_id == "vibescan.meta.findings_limit.semgrep"  # review M3: its own note
    assert note.title == "1 more Semgrep findings not shown (limit reached)"


def test_the_per_rule_file_cap(src, monkeypatch):
    monkeypatch.setattr(normalize, "MAX_FINDINGS_PER_RULE_FILE", 3)
    out = run(src, [res(src, line=n) for n in range(3, 8)])
    assert out.results_kept == 3 and out.dropped["capped"] == 2
