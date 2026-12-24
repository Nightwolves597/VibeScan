import dataclasses
import json
from pathlib import Path

import pytest

from app.findings.schema import FindingDraft
from app.scanners.parsers import BanditIssue, parse_bandit_json, parse_bandit_output

GOLDEN = Path(__file__).resolve().parents[1] / "fixtures" / "bandit_out" / "golden.json"


def test_finding_draft_fields_match_contract():
    names = [f.name for f in dataclasses.fields(FindingDraft)]
    assert names == [
        "category",
        "title",
        "severity",
        "confidence",
        "cwe",
        "owasp",
        "file",
        "line_start",
        "line_end",
        "snippet",
        "context",
        "evidence",
        "remediation",
        "source_tool",
        "rule_id",
        "severity_static",
    ]
    d = FindingDraft(
        category="injection",
        title="t",
        severity="high",
        confidence="medium",
        cwe="CWE-89",
        owasp="A03:2021",
        file="a.py",
        line_start=1,
        line_end=2,
        snippet="x",
        context=[],
        evidence={},
        remediation="r",
        source_tool="bandit",
        rule_id="B608",
    )
    assert d.severity_static is None


def test_parse_golden_issues_and_errors():
    issues, errors = parse_bandit_json(GOLDEN.read_bytes())
    assert len(issues) == 3
    assert errors == ["/ws/src/legacy/old_print.py: syntax error while parsing AST from file"]
    first = issues[0]
    assert isinstance(first, BanditIssue)
    assert first.test_id == "B301"
    assert first.test_name == "blacklist"
    assert first.severity == "MEDIUM"
    assert first.confidence == "HIGH"
    assert first.filename == "/ws/src/utils.py"
    assert first.line_number == 13
    assert first.line_range == [13]
    assert first.cwe_id == 502
    assert first.code.startswith("12 import pickle")
    assert first.more_info.endswith("#b301-pickle")
    assert first.text.startswith("Pickle and modules")


def test_parse_handles_multiline_range_and_missing_cwe():
    issues, _ = parse_bandit_json(GOLDEN.read_bytes())
    sql = issues[1]
    assert sql.line_range == [20, 21]
    assert sql.cwe_id == 89
    assert_used = issues[2]
    assert assert_used.cwe_id is None
    assert assert_used.test_id == "B101"


def test_parse_tolerates_empty_results_and_missing_keys():
    issues, errors = parse_bandit_json(json.dumps({"results": []}).encode())
    assert issues == [] and errors == []
    issues, errors = parse_bandit_json(b"{}")
    assert issues == [] and errors == []
    partial = {"results": [{"test_id": "B999", "filename": "x.py", "line_number": 3}]}
    issues, _ = parse_bandit_json(json.dumps(partial).encode())
    assert issues[0].line_range == [3]
    assert issues[0].severity == "UNDEFINED"
    assert issues[0].confidence == "UNDEFINED"
    assert issues[0].code == ""
    assert issues[0].test_name == "B999"


def test_parse_rejects_non_json():
    with pytest.raises(ValueError, match="not valid JSON"):
        parse_bandit_json(b"Traceback (most recent call last)")


def test_parse_rejects_non_object_top_level():
    with pytest.raises(ValueError, match="not valid JSON"):
        parse_bandit_json(b"[1, 2, 3]")


def test_parse_survives_malformed_fields():
    doc = {
        "results": [
            {"test_id": "B1", "filename": "a.py", "line_number": "abc", "line_range": "x"},
            "not-a-dict",
            {"test_id": "B2", "filename": "b.py", "line_number": 4, "issue_cwe": "bogus"},
        ],
        "errors": ["plain string", {"filename": "c.py"}],
    }
    issues, errors = parse_bandit_json(json.dumps(doc).encode())
    assert [i.test_id for i in issues] == ["B1", "B2"]
    assert issues[0].line_number == 0
    assert issues[0].line_range == [0]
    assert issues[1].cwe_id is None
    assert errors == [
        "result[1]: not an object",
        "errors[0]: not an object",
        "c.py: unknown error",
    ]


def test_parse_non_list_results_is_reported_not_silent():
    issues, errors = parse_bandit_json(json.dumps({"results": 7, "errors": "oops"}).encode())
    assert issues == []
    assert errors == [
        "bandit output: results is not a list",
        "bandit output: errors is not a list",
    ]


def test_parse_string_numbers_and_invalid_numbers():
    rows = [
        {"test_id": "B1", "filename": "a.py", "line_number": "13", "line_range": ["13", " 5"]},
        {"test_id": "B2", "filename": "a.py", "line_number": " 5"},
        {"test_id": "B3", "filename": "a.py", "line_number": "--5", "line_range": ["--5"]},
        {"test_id": "B4", "filename": "a.py", "line_number": "\u00b2"},
    ]
    issues, errors = parse_bandit_json(json.dumps({"results": rows}).encode())
    assert errors == []
    assert issues[0].line_number == 13
    assert issues[0].line_range == [13, 5]
    assert issues[1].line_number == 5
    assert issues[2].line_number == 0
    assert issues[2].line_range == [0]
    assert issues[3].line_number == 0


def test_parse_cwe_bool_is_none_and_string_id_parses():
    rows = [
        {"test_id": "B1", "filename": "a.py", "line_number": 1, "issue_cwe": True},
        {"test_id": "B2", "filename": "a.py", "line_number": 1, "issue_cwe": {"id": "89"}},
        {"test_id": "B3", "filename": "a.py", "line_number": 1, "issue_cwe": {"id": False}},
    ]
    issues, _ = parse_bandit_json(json.dumps({"results": rows}).encode())
    assert [i.cwe_id for i in issues] == [None, 89, None]


def test_parse_accepts_utf8_bom():
    doc = b'\xef\xbb\xbf{"results": [{"test_id": "B4", "filename": "a.py", "line_number": 2}]}'
    issues, errors = parse_bandit_json(doc)
    assert errors == []
    assert issues[0].test_id == "B4"


def test_parse_deep_nesting_raises_value_error():
    with pytest.raises(ValueError, match="not valid JSON"):
        parse_bandit_json(b"[" * 100000)


def test_parse_invalid_utf8_does_not_raise_unicode_error():
    doc = b'{"results": [{"test_id": "B3", "filename": "\xff\xfe.py", "line_number": 1}]}'
    issues, _ = parse_bandit_json(doc)
    assert issues[0].test_id == "B3"


def test_parse_bandit_output_names_the_files_bandit_errored_on():
    doc = {
        "results": [],
        "errors": [
            {"filename": "/w/src/app.py", "reason": "syntax error while parsing AST from file"},
            {"reason": "no filename"},
            "junk",
        ],
    }
    issues, errors, files = parse_bandit_output(json.dumps(doc).encode())
    assert issues == [] and len(errors) == 3
    assert files == {"/w/src/app.py"}
