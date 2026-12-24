import json

import pytest
from sqlalchemy import select

from app.analyzers import limits
from app.analyzers import run as arun
from app.analyzers.run import (
    analyzer_argv,
    build_drafts,
    category_outcomes,
    clean_findings,
    load_output,
    routes_doc,
    routes_summary,
)
from app.db.models import Finding, Scan, ScanEvent
from app.db.session import SessionFactory, init_db, make_engine
from app.intake.inventory import FileInfo
from app.intake.workspace import Workspace
from app.jobs.cancel import CancelToken, ScanCancelled
from app.jobs.events import ScanEvents
from app.jobs.procs import ProcResult
from tests.seed import seed_scan


def child(**over):
    base = {
        "version": 1,
        "status": "ran",
        "truncated": False,
        "apps": [],
        "routes": [],
        "unsupported": [],
        "edge": {"auth": False, "limit": False, "files": []},
        "findings": [],
        "stats": {},
    }
    return {**base, **over}


F = {
    "rule_id": "vibescan.rate_limit.login_unlimited",
    "category": "rate_limit",
    "severity": "high",
    "confidence": "high",
    "cwe": "CWE-307",
    "file": "app.py",
    "line_start": 4,
    "line_end": 5,
    "title": "x",
    "remediation_key": "vibescan.rate_limit.login_unlimited",
    "fw": "flask",
    "route_ids": ["rt_000000000000"],
    "slots": {"route": "POST /login", "fw": "Flask"},
    "variant": None,
    "details": {"class": "login"},
}


def write(tmp_path, doc):
    p = tmp_path / "out.json"
    p.write_text(json.dumps(doc) if isinstance(doc, dict) else doc, encoding="utf-8")
    return p


def test_argv_is_the_isolated_child():
    argv = analyzer_argv(arun.Path("/s/in.json"), arun.Path("/s/out.json"))
    assert argv[1:4] == ["-I", "-m", "app.analyzers"]
    assert argv[-2:] == [str(arun.Path("/s/in.json")), str(arun.Path("/s/out.json"))]


def test_load_problems(tmp_path, monkeypatch):
    assert load_output(tmp_path / "nope.json").problem == "missing"
    assert load_output(write(tmp_path, "{bad")).problem == "invalid"
    assert load_output(write(tmp_path, child(extra=1))).problem == "invalid"
    monkeypatch.setattr(arun, "MAX_ANALYZER_JSON_BYTES", 10)
    assert load_output(write(tmp_path, child())).problem == "oversize"


@pytest.mark.parametrize(
    "bad",
    [
        {"rule_id": "vibescan.rate_limit.nope"},
        {"category": "mfa"},
        {"file": "../etc/passwd"},
        {"file": "missing.py"},
        {"line_start": 99, "line_end": 99},
        {"severity": "urgent"},
    ],
)
def test_clean_findings_drops_untrusted_rows(tmp_path, bad):
    out = load_output(write(tmp_path, child(findings=[F, {**F, **bad}]))).output
    kept, dropped = clean_findings(out, {"app.py": 10})
    assert len(kept) == 1 and dropped == 1


def test_control_characters_are_stripped(tmp_path):
    out = load_output(
        write(
            tmp_path,
            child(
                findings=[
                    {
                        **F,
                        "slots": {"route": "POST /lo\x00gin", "fw": "Flask"},
                        "details": {"class": "lo\x1bgin"},
                    }
                ]
            ),
        )
    ).output
    (kept,), _ = clean_findings(out, {"app.py": 10})
    assert "\x00" not in kept.slots["route"] and kept.details["class"] == "lo?gin"


def test_drafts_render_titles_context_and_caps(tmp_path):
    (tmp_path / "app.py").write_text("".join(f"line{i}\n" for i in range(1, 11)), encoding="utf-8")
    out = load_output(write(tmp_path, child(findings=[F]))).output
    (d,), dropped = build_drafts(clean_findings(out, {"app.py": 10})[0], tmp_path, None, 5000)
    assert d.title == "POST /login has no rate limit (Flask login)" and d.source_tool == "analyzer"
    assert d.remediation.startswith("Anyone can try passwords") and d.cwe == "CWE-307" and d.owasp
    assert d.context[0] == "line1" and d.snippet == "line4\nline5"
    assert set(d.evidence) == {"tool", "detector", "framework", "route_ids", "routes", "details"}
    many = [
        {**F, "line_start": 1 + i % 9, "line_end": 1 + i % 9, "route_ids": [f"rt_{i:012x}"]}
        for i in range(130)
    ]
    out = load_output(write(tmp_path, child(findings=many))).output
    drafts, dropped = build_drafts(clean_findings(out, {"app.py": 10})[0], tmp_path, None, 5000)
    assert len(drafts) == 101 and drafts[-1].rule_id == "vibescan.meta.findings_limit.analyzer"
    assert dropped["capped"] == 30
    assert (
        build_drafts(clean_findings(out, {"app.py": 10})[0], tmp_path, ["session"], 5000)[1][
            "targeted"
        ]
        == 130
    )


def test_category_outcomes_table(tmp_path):
    def oc(**over):
        out = load_output(write(tmp_path, child(**over))).output
        return {
            c: (o.status, o.skip_code)
            for c, o in category_outcomes(
                out, applicable=True, status=over.get("status", "ran")
            ).items()
        }

    flask = [
        {
            "id": "ap_00000000",
            "framework": "flask",
            "root": ".",
            "entry_file": "a.py",
            "entry_line": 1,
            "routes": 0,
        }
    ]
    unsupported = [{"key": "go_http", "label": "Go net/http", "files": 1, "sample_file": "m.go"}]
    assert oc(apps=flask)["rate_limit"] == ("ran", None)
    assert oc(apps=flask, unsupported=unsupported)["api_auth"] == (
        "partial",
        "framework_unsupported",
    )
    assert oc()["mfa"] == ("partial", "no_framework_detected") and oc()["session"] == ("ran", None)
    assert oc(apps=flask, status="partial")["exposure"] == ("partial", None)
    assert {
        o.status for o in category_outcomes(None, applicable=True, status="skipped").values()
    } == {"skipped"}


def test_routes_summary_counts():
    route = {
        "id": "rt_000000000000",
        "app_id": "ap_00000000",
        "framework": "flask",
        "kind": "route",
        "methods": ["POST"],
        "path": "/login",
        "path_status": "resolved",
        "handler": "login",
        "file": "a.py",
        "line": 3,
        "handler_line": 4,
        "auth": {"state": "none", "evidence": []},
        "rate_limit": {"state": "none", "evidence": []},
        "csrf": {"state": "unknown", "evidence": []},
        "body": [],
        "body_limit": None,
        "flags": {
            "mutating": True,
            "classes": ["login"],
            "login_handler": True,
            "test_code": False,
        },
        "confidence": "high",
        "finding_rules": [],
    }
    doc = {
        "version": 1,
        "status": "ran",
        "reason": None,
        "truncated": False,
        "apps": [{"id": "ap_00000000"}],
        "routes": [route],
        "unsupported": [{"key": "php", "label": "PHP", "files": 3}],
        "edge": {"auth": False, "limit": False, "files": []},
    }
    s = routes_summary(doc)
    assert (
        s["total"],
        s["apps"],
        s["unprotected_mutating"],
        s["sensitive_unlimited"],
        s["unsupported"],
    ) == (1, 1, 1, 1, ["PHP"])
    assert s["auth"] == {
        "explicit": 0,
        "heuristic": 0,
        "global": 0,
        "edge": 0,
        "none": 1,
        "unknown": 0,
    }


# --- routes_doc and the phase end to end with a fake child (no real child process) ---------


ROUTE = {
    "id": "rt_000000000000",
    "app_id": "ap_00000000",
    "framework": "flask",
    "kind": "route",
    "methods": ["POST"],
    "path": "/login",
    "path_status": "resolved",
    "handler": "login",
    "file": "app.py",
    "line": 4,
    "handler_line": 5,
    "auth": {"state": "none", "evidence": []},
    "rate_limit": {"state": "none", "evidence": []},
    "csrf": {"state": "unknown", "evidence": []},
    "body": ["form"],
    "body_limit": None,
    "flags": {"mutating": True, "classes": ["login"], "login_handler": True, "test_code": False},
    "confidence": "high",
    "finding_rules": ["vibescan.rate_limit.login_unlimited"],
}
APP = {
    "id": "ap_00000000",
    "framework": "flask",
    "root": ".",
    "entry_file": "app.py",
    "entry_line": 2,
    "routes": 1,
}
STATS = {
    "files_considered": 1,
    "files_parsed": 1,
    "parse_failed": 0,
    "regex_timeouts": 0,
    "files_skipped": {"too_large_for_analysis": 0, "minified": 0, "max_files": 0, "total_bytes": 0},
    "frameworks": {"flask": 1},
    "unsupported": {},
    "routes_total": 1,
    "detectors": {"vibescan.rate_limit.login_unlimited": 1},
    "detectors_ran": ["vibescan.rate_limit.login_unlimited", "vibescan.not.a_rule"],
    "rechecked": ["app.py", "elsewhere.py"],
    "soft_deadline": False,
    "app_module_file": "x",
}


def test_routes_doc_sanitises_the_child_document(tmp_path):
    hostile = {
        **ROUTE,
        "path": "/lo\x1bgin",
        "auth": {"state": "sudo", "evidence": []},
        "finding_rules": ["vibescan.nope.x", "vibescan.rate_limit.login_unlimited"],
    }
    unsupported = [
        {"key": "php", "label": "P\x00HP", "files": 3},
        {"key": "cobol", "label": "COBOL", "files": 9},
        {"key": "sinatra", "label": "Sinatra", "files": 1, "sample_file": "app.rb"},
    ]
    out = load_output(
        write(tmp_path, child(apps=[APP], routes=[hostile], unsupported=unsupported))
    ).output
    doc = routes_doc(out, "framework_unsupported")
    (r,) = doc["routes"]
    assert r["path"] == "/lo?gin" and r["auth"]["state"] == "unknown"
    assert r["finding_rules"] == ["vibescan.rate_limit.login_unlimited"]
    assert [(u["key"], u["label"]) for u in doc["unsupported"]] == [
        ("php", "PHP"),
        ("sinatra", "Sinatra"),
    ]
    assert (doc["version"], doc["status"], doc["reason"]) == (1, "partial", "framework_unsupported")
    assert routes_summary(doc)["unsupported"] == ["Sinatra", "PHP"]
    ran = routes_doc(load_output(write(tmp_path, child(apps=[APP], routes=[ROUTE]))).output, None)
    assert ran["status"] == "ran" and set(ran) == {
        "version",
        "status",
        "reason",
        "truncated",
        "apps",
        "routes",
        "unsupported",
        "edge",
    }
    assert (
        load_output(write(tmp_path, child(routes=[{**ROUTE, "framework": "rails"}]))).problem
        == "invalid"
    )


@pytest.fixture
def phase_env(tmp_path, settings):
    settings.ensure_dirs()
    sf = SessionFactory(make_engine(settings.db_path))
    init_db(sf.kw["bind"])
    scan_id = seed_scan(sf, None, status="running")
    root = tmp_path / "ws"
    ws = Workspace(root, root / "src", root / "scratch")
    ws.src.mkdir(parents=True)
    ws.scratch.mkdir()
    (ws.src / "app.py").write_text("".join(f"line{i}\n" for i in range(1, 11)), encoding="utf-8")
    files = [
        FileInfo("app.py", "python", ["flask"], 60, 10, None),
        FileInfo("big.bin", None, [], 9, 0, "binary"),
    ]
    return sf, scan_id, ws, files


def fake_child(doc, calls):
    def run(argv, **kw):
        calls.append((argv, kw))
        if doc is not None:
            arun.Path(argv[-1]).write_text(json.dumps(doc), encoding="utf-8")
        return ProcResult(0 if doc is not None else 1, b"", b"Traceback: boom", 0.5)

    return run


def run_phase(sf, scan_id, ws, settings, files, selected=None, cancel=None):
    events = ScanEvents(sf, scan_id)
    return arun.run_analyzer_phase(
        sf,
        events,
        scan_id,
        ws,
        settings,
        cancel or CancelToken(),
        files,
        selected,
        events.band(76, 84),
        est_s=1.0,
        budget=5000,
    )


def test_phase_stores_findings_routes_and_diagnostics(phase_env, settings, monkeypatch):
    sf, scan_id, ws, files = phase_env
    calls = []
    doc = child(
        apps=[APP],
        routes=[ROUTE],
        findings=[F],
        stats=STATS,
        unsupported=[{"key": "sinatra", "label": "Sinatra", "files": 1}],
    )
    monkeypatch.setattr(arun, "run_hardened", fake_child(doc, calls))
    monkeypatch.setattr(limits, "ANALYZER_SOFT_DEADLINE_S", 7)
    phase = run_phase(sf, scan_id, ws, settings, files)
    ((argv, kw),) = calls
    assert argv[1:4] == ["-I", "-m", "app.analyzers"] and kw["cwd"] == ws.scratch
    assert kw["timeout_s"] == limits.ANALYZER_TIMEOUT_S
    manifest = json.loads((ws.scratch / "analyzer-in.json").read_text(encoding="utf-8"))
    assert [f["rel"] for f in manifest["files"]] == ["app.py"] and manifest["limits"] == {
        "soft_deadline_s": 7
    }
    assert phase.diag["status"] == "ran" and phase.errors == [] and phase.rechecked == {"app.py"}
    assert phase.detectors_ran == {"vibescan.rate_limit.login_unlimited"}
    assert (
        phase.outcomes["rate_limit"].status == "partial"
        and phase.outcomes["session"].status == "ran"
    )
    assert phase.summary["total"] == 1 and phase.summary["unsupported"] == ["Sinatra"]
    with sf() as s:
        scan = s.get(Scan, scan_id)
        (row,) = s.scalars(select(Finding).where(Finding.scan_id == scan_id)).all()
        messages = [
            e.message for e in s.scalars(select(ScanEvent).where(ScanEvent.scan_id == scan_id))
        ]
        stored = json.loads(scan.routes_json)
        diag = json.loads(scan.diagnostics_json)["analyzer"]
    assert (
        row.source_tool == "analyzer" and row.title == "POST /login has no rate limit (Flask login)"
    )
    ev = json.loads(row.evidence_json)
    assert ev["routes"] == [{"method": "POST", "path": "/login", "file": "app.py", "line": 4}]
    assert stored["routes"][0]["id"] == "rt_000000000000" and stored["status"] == "partial"
    assert diag["results_kept"] == 1 and diag["frameworks"] == {"flask": 1}
    assert set(diag) >= {
        "status",
        "skip_code",
        "returncode",
        "duration_s",
        "timed_out",
        "killed_for_memory",
        "truncated",
        "errors",
        "files_considered",
        "files_parsed",
        "parse_failed",
        "files_skipped",
        "regex_timeouts",
        "frameworks",
        "unsupported",
        "routes_total",
        "detectors",
        "results_kept",
        "dropped",
    }
    assert messages[0] == "Mapping routes and checking auth, rate limits and settings"
    assert "Some web frameworks aren't analysed yet: Sinatra (1 file)" in messages
    assert messages[-1] == (
        "Found 1 route(s) in 1 app(s) (Flask 1); 1 finding(s) from route and settings checks"
    )


def test_phase_without_output_is_skipped_and_writes_no_routes(phase_env, settings, monkeypatch):
    sf, scan_id, ws, files = phase_env
    monkeypatch.setattr(arun, "run_hardened", fake_child(None, []))
    phase = run_phase(sf, scan_id, ws, settings, files)
    assert (phase.diag["status"], phase.diag["skip_code"], phase.summary, phase.drafts) == (
        "skipped",
        "no_output",
        {},
        [],
    )
    assert {(o.status, o.skip_code) for o in phase.outcomes.values()} == {("skipped", "no_output")}
    assert phase.errors and all(e.startswith("analyzer:") for e in phase.errors)
    with sf() as s:
        assert s.get(Scan, scan_id).routes_json == "[]"


def test_phase_soft_deadline_and_parse_failures_are_partial(phase_env, settings, monkeypatch):
    sf, scan_id, ws, files = phase_env
    stats = {**STATS, "soft_deadline": True, "parse_failed": 2}
    monkeypatch.setattr(
        arun, "run_hardened", fake_child(child(status="partial", apps=[APP], stats=stats), [])
    )
    phase = run_phase(sf, scan_id, ws, settings, files)
    assert phase.diag["status"] == "partial" and phase.outcomes["session"] == arun.ScannerOutcome(
        "partial", None, True, True
    )
    assert any("stopped after" in e for e in phase.errors)
    with sf() as s:
        warns = [e.message for e in s.scalars(select(ScanEvent).where(ScanEvent.level == "warn"))]
    assert "Could not parse 2 file(s) for route analysis" in warns and warns[-1].startswith(
        "Found 0 route(s)"
    )


def test_phase_cancelled_child_raises(phase_env, settings, monkeypatch):
    sf, scan_id, ws, files = phase_env
    monkeypatch.setattr(
        arun, "run_hardened", lambda *a, **k: ProcResult(None, b"", b"", 0.0, cancelled=True)
    )
    with pytest.raises(ScanCancelled):
        run_phase(sf, scan_id, ws, settings, files)


def test_phase_without_candidate_files_never_starts_the_child(phase_env, settings, monkeypatch):
    sf, scan_id, ws, _ = phase_env
    monkeypatch.setattr(
        arun, "run_hardened", lambda *a, **k: pytest.fail("the child must not start")
    )
    phase = run_phase(sf, scan_id, ws, settings, [FileInfo("main.go", "go", [], 10, 1, None)])
    assert {o for o in phase.outcomes.values()} == {
        arun.ScannerOutcome("skipped", "no_supported_files", False, True)
    }
    assert phase.diag["skip_code"] == "no_supported_files" and phase.summary == {}


def test_skipped_phase_carries_the_error():
    phase = arun.skipped_phase("analyzer: RuntimeError: boom")
    assert phase.diag["errors"] == phase.errors == ["analyzer: RuntimeError: boom"]
    assert phase.diag["status"] == "skipped" and phase.summary == {} and phase.drafts == []
    assert {o.skip_code for o in phase.outcomes.values()} == {"no_output"}


def test_routes_summary_lists_unsupported_labels_in_the_spec_display_order():
    """spec §9.2 / §14 golden: Sinatra, Go net/http, Spring, PHP; the other keys keep their §5.1
    table places (routes_json.unsupported keeps its files-descending order)."""
    rows = [("php", "PHP", 4), ("sinatra", "Sinatra", 1), ("spring", "Spring", 2)]
    rows += [("go_http", "Go net/http", 1), ("rails", "Rails", 1), ("nestjs", "NestJS", 1)]
    doc = {"status": "partial", "routes": [], "apps": []}
    doc["unsupported"] = [{"key": k, "label": label, "files": n} for k, label, n in rows]
    assert routes_summary(doc)["unsupported"] == [
        "Sinatra",
        "Rails",
        "Go net/http",
        "Spring",
        "PHP",
        "NestJS",
    ]


SECRET = "sk_live_0123456789abcdef"
VENV = "/Users/someone/vibescan/backend/.venv/lib/python3.13/site-packages/app/analyzers"


def stderr_child(stderr: bytes, returncode: int = 1):
    return lambda *a, **k: ProcResult(returncode, b"", stderr, 0.1)


@pytest.mark.parametrize(
    ("stderr", "expected"),
    [
        (
            (
                "Traceback (most recent call last):\n"
                f'  File "{VENV}/analyze.py", line 412, in analyze\n'
                f"    table[name]\nKeyError: '{SECRET}'\n"
            ).encode(),
            "analyzer: produced no output (exit 1, KeyError)",
        ),
        (
            (
                f'  File "{VENV}/x.py", line 1\njson.decoder.JSONDecodeError: '
                f"Expecting value near {SECRET}\n"
            ).encode(),
            # not a builtin exception name: reported as the fixed fallback only
            "analyzer: produced no output (exit 1, AnalyzerError)",
        ),
        (
            # A multi-line message: the upload text sits on the last line, not the type.
            f"Traceback ...\nValueError: bad route\npassword: {SECRET}\n".encode(),
            "analyzer: produced no output (exit 1, ValueError)",
        ),
        (b"MemoryError\n", "analyzer: produced no output (exit 1, MemoryError)"),
        (f"{VENV}/analyze.py: {SECRET}\n".encode(), "analyzer: produced no output (exit 1)"),
        (b"", "analyzer: produced no output (exit 1)"),
        (b"\xff\xfe" * 4000, "analyzer: produced no output (exit 1)"),
        (b"X" * 200 + b"Error: " + SECRET.encode(), "analyzer: produced no output (exit 1)"),
        (
            # an upload-derived identifier shaped like an exception name is never echoed
            f"Traceback ...\nValueError: bad route\nAWS_{SECRET}Error: x\n".encode(),
            "analyzer: produced no output (exit 1, AnalyzerError)",
        ),
        (b"KeyboardInterrupt\n", "analyzer: produced no output (exit 1, KeyboardInterrupt)"),
    ],
    ids=[
        "keyerror",
        "dotted",
        "multiline",
        "bare",
        "no-type",
        "empty",
        "binary",
        "long-name",
        "upload-name",
        "interrupt",
    ],
)
def test_no_output_error_keeps_only_the_exception_type(
    phase_env, settings, monkeypatch, stderr, expected
):
    """Final review minor 1: the child's stderr tail carried absolute venv paths and the
    exception message (which can quote upload text) into scanner_errors."""
    sf, scan_id, ws, files = phase_env
    monkeypatch.setattr(arun, "run_hardened", stderr_child(stderr))
    phase = run_phase(sf, scan_id, ws, settings, files)
    assert phase.errors == phase.diag["errors"] == [expected]
    assert SECRET not in json.dumps(phase.diag) and "/Users/" not in json.dumps(phase.diag)


def test_exception_type_scan_is_bounded():
    """The type lookup reads at most the capped tail: a huge stderr returns quickly."""
    import time

    blob = ("  frame line\n" * 200_000 + "OSError: x\n").encode()
    start = time.monotonic()
    assert arun._exception_type(blob) == "OSError"
    assert arun._exception_type(b"Error: x\n" * 100_000 + b"\n" * 600) is None
    assert time.monotonic() - start < 2.0


def _pipeline_phase(sf, scan_id, ws, settings, files):
    from app.jobs import pipeline

    events = ScanEvents(sf, scan_id)
    return pipeline._phase_analyzers(
        sf,
        events,
        scan_id,
        ws,
        settings,
        CancelToken(),
        files,
        None,
        events.band(76, 84),
        est_s=1.0,
        budget=5000,
    )


def _analyzer_rows(sf, scan_id):
    with sf() as s:
        return s.scalars(
            select(Finding).where(Finding.scan_id == scan_id, Finding.source_tool == "analyzer")
        ).all()


def _boom(*a, **k):
    raise RuntimeError("boom")


def _diag_boom_with_stats(real):
    def diag(**kw):
        if kw.get("stats") is not None:
            raise RuntimeError("boom")
        return real(**kw)

    return diag


@pytest.mark.parametrize("target", ["_write_routes_json", "routes_summary", "_diag"])
def test_a_failure_after_validation_stores_no_analyzer_rows(
    phase_env, settings, monkeypatch, target
):
    """Final review minor 2: when _write_routes_json, routes_summary or _diag raised, the drafts
    were already stored while the pipeline's catch-all reported the phase skipped/no_output, so
    coverage said the categories were skipped while their findings were listed."""
    sf, scan_id, ws, files = phase_env
    doc = child(apps=[APP], routes=[ROUTE], findings=[F], stats=STATS)
    monkeypatch.setattr(arun, "run_hardened", fake_child(doc, []))
    fail = _diag_boom_with_stats(arun._diag) if target == "_diag" else _boom
    monkeypatch.setattr(arun, target, fail)
    phase = _pipeline_phase(sf, scan_id, ws, settings, files)
    assert (phase.diag["status"], phase.diag["skip_code"]) == ("skipped", "no_output")
    assert {o.status for o in phase.outcomes.values()} == {"skipped"}
    assert _analyzer_rows(sf, scan_id) == []
    with sf() as s:
        assert s.get(Scan, scan_id).routes_json == "[]"


def test_a_failed_store_leaves_no_routes_document(phase_env, settings, monkeypatch):
    """persist_drafts is the last fallible write: when it raises, the routes document written
    just before it is reset, so neither findings nor routes outlive a skipped phase."""
    sf, scan_id, ws, files = phase_env
    doc = child(apps=[APP], routes=[ROUTE], findings=[F], stats=STATS)
    monkeypatch.setattr(arun, "run_hardened", fake_child(doc, []))
    monkeypatch.setattr(arun, "persist_drafts", _boom)
    phase = _pipeline_phase(sf, scan_id, ws, settings, files)
    assert (phase.diag["status"], phase.summary) == ("skipped", {})
    assert _analyzer_rows(sf, scan_id) == []
    with sf() as s:
        assert s.get(Scan, scan_id).routes_json == "[]"


def test_a_cancel_while_storing_resets_the_routes_document(phase_env, settings, monkeypatch):
    sf, scan_id, ws, files = phase_env
    doc = child(apps=[APP], routes=[ROUTE], findings=[F], stats=STATS)
    monkeypatch.setattr(arun, "run_hardened", fake_child(doc, []))
    cancel = CancelToken()
    real = arun.persist_drafts

    def cancel_then_store(*a, **k):
        cancel.set()
        return real(*a, **k)

    monkeypatch.setattr(arun, "persist_drafts", cancel_then_store)
    with pytest.raises(ScanCancelled):
        run_phase(sf, scan_id, ws, settings, files, cancel=cancel)
    assert _analyzer_rows(sf, scan_id) == []
    with sf() as s:
        assert s.get(Scan, scan_id).routes_json == "[]"


def test_exception_names_are_builtins_or_the_fallback():
    assert arun.exception_name("ValueError") == "ValueError"
    assert arun.exception_name("BaseExceptionGroup") == "BaseExceptionGroup"
    assert arun.exception_name("AWS_SECRETError") == "AnalyzerError"
    assert arun.exception_name("ValidationError") == "AnalyzerError"
    assert arun.exception_name("print") == "AnalyzerError"  # a builtin, not an exception
    assert arun.exception_name("Warning") == "Warning"
