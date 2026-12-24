# ruff: noqa: F811  (pytest fixtures imported from test_run_scan are redefined as parameters)
"""The `analyzers` phase inside run_scan (M3 spec §7.1, §7.2): band, summary, resets."""

import json

from app.analyzers import limits
from app.analyzers import run as arun
from app.jobs import pipeline
from app.jobs.cancel import CancelToken
from app.jobs.pipeline import run_scan
from app.jobs.procs import ProcResult
from tests.helpers import make_zip
from tests.unit.test_run_scan import _load, _seed, sf, tmp_data_dir  # noqa: F401

APP = (
    b"from flask import Flask, request\napp = Flask(__name__)\n\n@app.post('/login')\ndef login():\n"
    b"    return verify_password(request.form['password'])\n"
)


def summary_of(scan):
    return json.loads(scan.summary_json)


def test_analyzers_phase_sits_between_semgrep_and_summary(sf, settings, tmp_path):
    sid = _seed(sf, make_zip(tmp_path, {"app.py": APP}))
    run_scan(sid, sf, settings, CancelToken())
    scan, _, events, findings, _ = _load(sf, sid)
    phases = [e.phase for e in events]
    assert scan.status == "done" and phases.index("analyzers") > phases.index("semgrep")
    assert phases.index("analyzers") < phases.index("summary")
    pcts = [e.progress_pct for e in events if e.progress_pct is not None]
    assert pcts == sorted(pcts) and max(pcts[:-1]) <= 99 and pcts[-1] == 100
    assert any(e.phase == "analyzers" and 76 <= (e.progress_pct or 76) <= 84 for e in events)
    s = summary_of(scan)
    assert s["scanner"]["analyzer"]["status"] == "ran" and s["routes"]["total"] == 1
    assert (s["coverage"]["rate_limit"], s["coverage"]["mfa"]) == ("ran", "ran")
    assert json.loads(scan.routes_json)["version"] == 1
    assert {f.rule_id for f in findings if f.source_tool == "analyzer"} >= {
        "vibescan.rate_limit.login_unlimited"
    }


def test_child_without_output_skips_and_the_scan_is_done(sf, settings, tmp_path, monkeypatch):
    monkeypatch.setattr(arun, "run_hardened", lambda *a, **k: ProcResult(1, b"", b"boom", 0.1))
    sid = _seed(sf, make_zip(tmp_path, {"app.py": APP}))
    run_scan(sid, sf, settings, CancelToken())
    scan = _load(sf, sid)[0]
    s = summary_of(scan)
    assert scan.status == "done" and s["scanner"]["analyzer"]["skip_code"] == "no_output"
    assert (s["coverage"]["rate_limit"], s["coverage_reasons"]["rate_limit"]) == (
        "skipped",
        "no_output",
    )
    assert scan.routes_json == "[]" and any(e.startswith("analyzer:") for e in s["scanner_errors"])


def test_an_exception_in_the_phase_never_fails_the_scan(sf, settings, tmp_path, monkeypatch):
    def boom(*a, **k):
        raise RuntimeError("boom")

    monkeypatch.setattr(pipeline, "run_analyzer_phase", boom)
    sid = _seed(sf, make_zip(tmp_path, {"app.py": APP}))
    run_scan(sid, sf, settings, CancelToken())
    s = summary_of(_load(sf, sid)[0])
    assert s["scanner"]["analyzer"]["errors"] == ["analyzer: RuntimeError"]
    assert "routes" not in s


def test_a_phase_exception_reports_only_a_builtin_type_name(sf, settings, tmp_path, monkeypatch):
    """Re-review minor B: the message (which can quote upload text) and a non-builtin type name
    never reach scanner_errors."""
    secret = "sk_live_UPLOADTEXT"
    upload_type = type(f"{secret}Error", (Exception,), {})

    def boom(*a, **k):
        raise upload_type(f"bad route {secret}")

    monkeypatch.setattr(pipeline, "run_analyzer_phase", boom)
    sid = _seed(sf, make_zip(tmp_path, {"app.py": APP}))
    run_scan(sid, sf, settings, CancelToken())
    scan = _load(sf, sid)[0]
    s = summary_of(scan)
    assert s["scanner"]["analyzer"]["errors"] == ["analyzer: AnalyzerError"]
    assert secret not in scan.summary_json


def test_cancel_during_the_analyzers_phase_clears_routes_and_findings(
    sf, settings, tmp_path, monkeypatch
):
    token = CancelToken()

    def cancelled(*a, **k):
        token.set()
        return ProcResult(None, b"", b"", 0.0, cancelled=True)

    monkeypatch.setattr(arun, "run_hardened", cancelled)
    sid = _seed(sf, make_zip(tmp_path, {"app.py": APP}))
    run_scan(sid, sf, settings, token)
    scan, _, _, findings, _ = _load(sf, sid)
    assert (scan.status, findings, scan.routes_json) == ("cancelled", [], "[]")


def test_soft_deadline_zero_is_partial(sf, settings, tmp_path, monkeypatch):
    monkeypatch.setattr(limits, "ANALYZER_SOFT_DEADLINE_S", 0)
    sid = _seed(sf, make_zip(tmp_path, {"app.py": APP}))
    run_scan(sid, sf, settings, CancelToken())
    s = summary_of(_load(sf, sid)[0])
    assert (
        s["scanner"]["analyzer"]["status"] == "partial" and s["coverage"]["rate_limit"] == "partial"
    )
