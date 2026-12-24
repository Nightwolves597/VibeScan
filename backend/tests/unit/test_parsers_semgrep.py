import json

import pytest

from app.scanners.parsers import SemgrepError, parse_semgrep_json

RESULT = {
    "check_id": "Users.x.rules.vendor.python.lang.security.audit.eval-detected.eval-detected",
    "path": "/ws/src/app.py",
    "start": {"line": 25, "col": 5},
    "end": {"line": 25, "col": 19},
    "extra": {
        "severity": "WARNING",
        "message": "eval",
        "lines": "requires login",
        "fingerprint": "requires login",
        "metadata": {"cwe": ["CWE-95"], "category": "security"},
    },
}


def doc(**kw) -> bytes:
    base = {
        "version": "1.181.0",
        "results": [RESULT],
        "errors": [],
        "paths": {"scanned": ["/ws/src/app.py"]},
    }
    return json.dumps({**base, **kw}).encode()


def test_reads_results_paths_and_version():
    out = parse_semgrep_json(doc())
    (r,) = out.results
    assert (r.path, r.start_line, r.start_col, r.end_line, r.end_col, r.severity, r.message) == (
        "/ws/src/app.py",
        25,
        5,
        25,
        19,
        "WARNING",
        "eval",
    )
    assert r.metadata["cwe"] == ["CWE-95"] and "requires login" not in repr(r)
    assert (out.scanned, out.version, out.skipped_results) == (["/ws/src/app.py"], "1.181.0", 0)


def test_malformed_results_are_skipped_and_counted():
    bad = [{"check_id": 3}, {"path": "x"}, "nope", {**RESULT, "start": {"line": "x"}}]
    out = parse_semgrep_json(doc(results=[*bad, RESULT]))
    assert len(out.results) == 1 and out.skipped_results == 4


def test_non_dict_metadata_becomes_empty_and_severity_falls_back():
    extra = {"message": "m", "metadata": {"severity": "ERROR"}}
    assert (
        parse_semgrep_json(doc(results=[{**RESULT, "extra": extra}])).results[0].severity == "ERROR"
    )
    assert (
        parse_semgrep_json(doc(results=[{**RESULT, "extra": {"metadata": []}}])).results[0].metadata
        == {}
    )


def test_errors_accept_a_string_or_a_list_type():
    errors = [
        {
            "code": 3,
            "level": "warn",
            "type": ["PartialParsing", [{"path": "a.py"}]],
            "message": "m",
            "path": "/ws/src/a.py",
        },
        {"code": 7, "level": "error", "type": "MissingConfig", "message": "no"},
    ]
    assert parse_semgrep_json(doc(errors=errors)).errors == [
        SemgrepError(3, "warn", ("PartialParsing",), "m", "/ws/src/a.py"),
        SemgrepError(7, "error", ("MissingConfig",), "no", None),
    ]


@pytest.mark.parametrize("data", [b"not json", b"[1, 2]", b"\xff\xfe", b""])
def test_non_json_or_non_object_raises_value_error(data):
    with pytest.raises(ValueError, match="semgrep output is not valid JSON"):
        parse_semgrep_json(data)
