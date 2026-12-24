import asyncio
import importlib.util
import json
import shutil
import time
from pathlib import Path

import pytest
from sqlalchemy import select

from app.analyzers import run as analyzer_run
from app.config import get_settings
from app.db.models import Finding, Scan, ScanEvent, ScanFile, Upload
from app.db.session import SessionFactory, init_db, make_engine
from app.findings.statuses import CARRY_STATUSES
from app.ids import new_id
from app.intake.extract import BombDetected
from app.jobs import events as events_mod
from app.jobs import hooks, pipeline
from app.jobs.cancel import CancelToken
from app.jobs.pipeline import run_scan
from app.jobs.procs import ProcResult
from tests.conftest import FIXTURE_PROJECTS
from tests.helpers import make_zip, zip_project
from tests.seed import seed_project

HAS_BANDIT = importlib.util.find_spec("bandit") is not None
needs_bandit = pytest.mark.skipif(not HAS_BANDIT, reason="bandit not installed in the venv")
CAPS_OK = {
    "semgrep": {"available": False, "version": None, "reason": "not installed"},
    "bandit": {"available": True, "version": "1.9.4"},
    "written_at": "2026-10-16T12:00:00Z",
}


@pytest.fixture
def tmp_data_dir(tmp_path_factory, monkeypatch):
    """Like conftest's, but outside the test-named tmp_path: bandit.yaml's B101 skips are fnmatch
    globs over the whole path, so a workspace under `test_*/` would hide every assert."""
    data = tmp_path_factory.mktemp("d") / "data"
    monkeypatch.setenv("VIBESCAN_DATA_DIR", str(data))
    get_settings.cache_clear()
    yield data
    get_settings.cache_clear()


@pytest.fixture
def sf(settings):
    settings.ensure_dirs()
    settings.capabilities_path.write_text(json.dumps(CAPS_OK), encoding="utf-8")
    engine = make_engine(settings.db_path)
    init_db(engine)
    return SessionFactory(engine)


@pytest.fixture
def no_analyzer_files(monkeypatch):
    """Pins Bandit's own effect on the grade: the route analyzer finds no file it reads, so
    `session`/`exposure` do not run either (M3 §7.5; the analyzer's grade is tested in
    test_run_scan_analyzer.py and at test_run_scan_targeted_without_bandit_tests_has_no_grade)."""
    monkeypatch.setattr(analyzer_run, "is_candidate", lambda _rel: False)


def _seed(
    sf, archive: Path, *, mode="full", categories=None, kind="zip", project_id: str | None = None
) -> str:
    upload_id, scan_id = new_id(), new_id()
    with sf() as s:
        s.add(
            Upload(
                id=upload_id,
                display_name=archive.name,
                size_bytes=archive.stat().st_size,
                sha256="0" * 64,
                kind=kind,
                status="accepted",
                reject_reason=None,
                entry_count=1,
                declared_bytes=1,
                skipped_json="[]",
                stored_path=str(archive),
            )
        )
        s.flush()  # models have no relationship(): the Upload row must exist before the Scan
        s.add(
            Scan(
                id=scan_id,
                upload_id=upload_id,
                project_id=project_id,
                mode=mode,
                categories_json=json.dumps(categories or []),
                status="queued",
                phase="queued",
                progress_pct=0,
            )
        )
        s.commit()
    return scan_id


def _load(sf, scan_id):
    with sf() as s:
        scan = s.get(Scan, scan_id)
        upload = s.get(Upload, scan.upload_id) if scan.upload_id else None
        events = s.scalars(
            select(ScanEvent).where(ScanEvent.scan_id == scan_id).order_by(ScanEvent.id)
        ).all()
        findings = s.scalars(select(Finding).where(Finding.scan_id == scan_id)).all()
        files = s.scalars(select(ScanFile).where(ScanFile.scan_id == scan_id)).all()
    return scan, upload, events, findings, files


@needs_bandit
def test_run_scan_full_flask_vibe_is_done_with_findings(sf, settings, tmp_path):
    archive = zip_project(tmp_path, FIXTURE_PROJECTS / "flask-vibe")
    scan_id = _seed(sf, archive)
    run_scan(scan_id, sf, settings, CancelToken())
    scan, upload, events, findings, files = _load(sf, scan_id)
    assert scan.status == "done" and scan.phase == "done" and scan.progress_pct == 100
    assert scan.started_at is not None and scan.finished_at is not None and scan.error_text is None
    assert len(findings) >= 8
    cats = {f.category for f in findings}
    assert {"injection", "exposure", "protocols", "payload_svg"} <= cats
    summary = json.loads(scan.summary_json)
    assert summary["total"] == len(findings)
    assert summary["coverage"]["injection"] == "ran" and summary["coverage"]["email_auth"] == "n/a"
    assert summary["coverage"]["mfa"] == "ran"
    assert summary["scanner"]["bandit"]["returncode"] == 0
    assert summary["scanner"]["bandit"]["timed_out"] is False
    assert summary["grade"] in "ABCDF"
    assert not archive.exists() and upload.stored_path is None
    ws = Path(scan.workspace_path)
    assert (ws / "src" / "app.py").is_file() and (ws / "scratch" / "bandit.json").is_file()
    phases = [e.phase for e in events]
    for ph in ("extract", "inventory", "bandit", "summary", "done"):
        assert ph in phases, ph
    assert [e.progress_pct for e in events if e.progress_pct is not None] == sorted(
        e.progress_pct for e in events if e.progress_pct is not None
    )
    assert len(files) >= 5 and {f.rel_path for f in files} >= {"app.py", "auth.py", "config.py"}
    assert json.loads(scan.capabilities_json)["bandit_available"] is True
    assert all(json.loads(f.context_json) for f in findings if f.line_start)


@needs_bandit
def test_run_scan_with_no_python_files_is_done_with_zero_findings(
    sf, settings, tmp_path, no_analyzer_files
):
    archive = make_zip(tmp_path, {"index.js": b"console.log('hi')\n", "package.json": b"{}\n"})
    scan_id = _seed(sf, archive)
    run_scan(scan_id, sf, settings, CancelToken())
    scan, _, events, findings, _ = _load(sf, scan_id)
    assert scan.status == "done" and findings == []
    summary = json.loads(scan.summary_json)
    assert summary["total"] == 0 and summary["grade"] is None and summary["incomplete"] is True
    assert summary["coverage"]["injection"] == "skipped"
    assert any("nothing to scan" in e.message for e in events)
    assert events[-1].phase == "done" and "no grade" in events[-1].message


@needs_bandit
def test_run_scan_keeps_going_when_a_file_cannot_be_parsed(sf, settings, tmp_path):
    files = {
        p.relative_to(FIXTURE_PROJECTS / "flask-vibe").as_posix(): p.read_bytes()
        for p in (FIXTURE_PROJECTS / "flask-vibe").rglob("*")
        if p.is_file()
    }
    files["legacy/old_print.py"] = b'print "hello"\n'
    archive = make_zip(tmp_path, files)
    scan_id = _seed(sf, archive)
    run_scan(scan_id, sf, settings, CancelToken())
    scan, _, _, findings, _ = _load(sf, scan_id)
    assert scan.status == "done" and len(findings) >= 8
    summary = json.loads(scan.summary_json)
    assert any("old_print.py" in e for e in summary["scanner_errors"])
    assert any("old_print.py" in e for e in summary["scanner"]["bandit"]["errors"])
    ws_root = str(Path(scan.workspace_path).resolve())
    for e in summary["scanner_errors"] + summary["scanner"]["bandit"]["errors"]:
        assert ws_root not in e and str(settings.data_dir) not in e, e
    assert any(e.startswith("legacy/old_print.py:") for e in summary["scanner_errors"])


def test_run_scan_bandit_unavailable_warns_and_skips(sf, settings, tmp_path):
    caps = dict(CAPS_OK, bandit={"available": False, "version": None})
    settings.capabilities_path.write_text(json.dumps(caps), encoding="utf-8")
    archive = zip_project(tmp_path, FIXTURE_PROJECTS / "flask-vibe")
    scan_id = _seed(sf, archive)
    run_scan(scan_id, sf, settings, CancelToken())
    scan, _, events, findings, _ = _load(sf, scan_id)
    assert scan.status == "done" and all(f.source_tool == "analyzer" for f in findings)
    summary = json.loads(scan.summary_json)
    assert summary["coverage"]["injection"] == "skipped"
    assert any(e.level == "warn" and "Bandit" in e.message for e in events)
    assert summary["scanner"]["bandit"]["errors"] == ["bandit: unavailable on this machine"]
    assert not (Path(scan.workspace_path) / "scratch" / "bandit.json").exists()


def _touch(tmp_path: Path) -> Path:
    p = tmp_path / "placeholder.zip"
    p.write_bytes(b"PK\x05\x06" + b"\x00" * 18)  # a valid empty zip
    return p


def test_run_scan_missing_archive_fails_with_hint(sf, settings, tmp_path):
    scan_id = _seed(sf, _touch(tmp_path))
    with sf() as s:
        upload = s.get(Upload, s.get(Scan, scan_id).upload_id)
        upload.stored_path = str(tmp_path / "gone.zip")
        s.commit()
    run_scan(scan_id, sf, settings, CancelToken())
    scan, _, events, _, _ = _load(sf, scan_id)
    assert scan.status == "failed" and scan.phase == "extract"
    assert "no longer available" in scan.error_text
    assert events[-1].level == "error" and "Upload the project again" in events[-1].message
    assert scan.finished_at is not None


def test_run_scan_bomb_detected_fails(sf, settings, tmp_path, monkeypatch):
    archive = zip_project(tmp_path, FIXTURE_PROJECTS / "flask-vibe")
    scan_id = _seed(sf, archive)

    def boom(*a, **k):
        raise BombDetected("declared 1 KiB, wrote 600 MiB")

    monkeypatch.setattr(pipeline, "extract", boom)
    run_scan(scan_id, sf, settings, CancelToken())
    scan, upload, events, _, _ = _load(sf, scan_id)
    assert scan.status == "failed" and "decompression bomb" in scan.error_text
    assert archive.exists() and upload.stored_path == str(archive)  # archive kept on failure
    assert scan.workspace_path is None
    assert not any(settings.ws_dir.iterdir())  # the half-built workspace was removed
    assert events[-1].level == "error"


def test_run_scan_precancelled_is_cancelled(sf, settings, tmp_path):
    archive = zip_project(tmp_path, FIXTURE_PROJECTS / "flask-vibe")
    scan_id = _seed(sf, archive)
    token = CancelToken()
    token.set()
    run_scan(scan_id, sf, settings, token)
    scan, _, events, _, _ = _load(sf, scan_id)
    assert scan.status == "cancelled" and scan.finished_at is not None
    assert events[-1].message == "Cancelled by user"


def test_run_scan_cancelled_during_bandit_is_marked_cancelled(sf, settings, tmp_path, monkeypatch):
    archive = zip_project(tmp_path, FIXTURE_PROJECTS / "flask-vibe")
    scan_id = _seed(sf, archive)
    token = CancelToken()

    def fake_run_bandit(ws, settings_, cancel, test_ids=None, **_kw):
        cancel.set()
        return ProcResult(
            returncode=None, stdout=b"", stderr=b"", duration_s=0.3, cancelled=True
        ), ws.scratch / "bandit.json"

    monkeypatch.setattr(pipeline, "run_bandit", fake_run_bandit)
    run_scan(scan_id, sf, settings, token)
    scan, _, events, findings, _ = _load(sf, scan_id)
    assert scan.status == "cancelled" and scan.phase == "bandit" and findings == []
    assert events[-1].level == "warn"


@needs_bandit
def test_run_scan_targeted_filters_categories_and_coverage(sf, settings, tmp_path):
    archive = zip_project(tmp_path, FIXTURE_PROJECTS / "flask-vibe")
    scan_id = _seed(sf, archive, mode="targeted", categories=["injection"])
    run_scan(scan_id, sf, settings, CancelToken())
    scan, _, _, findings, _ = _load(sf, scan_id)
    assert scan.status == "done" and findings
    assert {f.category for f in findings} == {"injection"}
    cov = json.loads(scan.summary_json)["coverage"]
    assert cov["injection"] == "ran" and cov["exposure"] == "n/a"


def test_run_scan_targeted_without_bandit_tests_skips_bandit(sf, settings, tmp_path, monkeypatch):
    archive = zip_project(tmp_path, FIXTURE_PROJECTS / "flask-vibe")
    scan_id = _seed(sf, archive, mode="targeted", categories=["mfa", "rate_limit"])
    monkeypatch.setattr(pipeline, "run_bandit", lambda *a, **k: pytest.fail("Bandit must not run"))
    run_scan(scan_id, sf, settings, CancelToken())
    scan, _, events, findings, _ = _load(sf, scan_id)
    assert scan.status == "done" and all(f.source_tool == "analyzer" for f in findings)
    assert any("no Bandit tests" in e.message for e in events)


@needs_bandit
def test_run_scan_quarantines_scanner_config_and_emits_meta_finding(sf, settings, tmp_path):
    files = {
        p.relative_to(FIXTURE_PROJECTS / "flask-vibe").as_posix(): p.read_bytes()
        for p in (FIXTURE_PROJECTS / "flask-vibe").rglob("*")
        if p.is_file()
    }
    files[".bandit"] = b"[bandit]\nskips: B608,B602\n"
    archive = make_zip(tmp_path, files)
    scan_id = _seed(sf, archive)
    run_scan(scan_id, sf, settings, CancelToken())
    scan, _, _, findings, _ = _load(sf, scan_id)
    assert scan.status == "done"
    meta = [f for f in findings if f.rule_id == "vibescan.meta.scanner_config"]
    assert len(meta) == 1 and meta[0].file == ".bandit" and meta[0].category == "meta"
    assert any(f.rule_id == "B608" for f in findings)  # the quarantined config did not suppress
    assert (Path(scan.workspace_path) / "src" / ".bandit.vibescan-quarantined").exists()


def test_run_scan_unknown_or_finished_scan_is_a_noop(sf, settings, tmp_path):
    run_scan("does-not-exist", sf, settings, CancelToken())  # must not raise
    archive = zip_project(tmp_path, FIXTURE_PROJECTS / "flask-vibe")
    scan_id = _seed(sf, archive)
    with sf() as s:
        s.get(Scan, scan_id).status = "cancelled"
        s.commit()
    run_scan(scan_id, sf, settings, CancelToken())
    scan, _, events, _, _ = _load(sf, scan_id)
    assert scan.status == "cancelled" and events == [] and archive.exists()


def test_run_scan_cleanup_failure_does_not_hide_the_extract_error(
    sf, settings, tmp_path, monkeypatch
):
    archive = zip_project(tmp_path, FIXTURE_PROJECTS / "flask-vibe")
    scan_id = _seed(sf, archive)

    def boom(*a, **k):
        raise BombDetected("declared 1 KiB, wrote 600 MiB")

    def cannot_remove(path):
        raise PermissionError("locked by another process")

    monkeypatch.setattr(pipeline, "extract", boom)
    monkeypatch.setattr(pipeline, "remove_tree", cannot_remove)
    run_scan(scan_id, sf, settings, CancelToken())
    scan, _, events, _, _ = _load(sf, scan_id)
    assert scan.status == "failed" and "decompression bomb" in scan.error_text
    assert "locked" not in scan.error_text
    assert events[-1].level == "error"


@needs_bandit
def test_run_scan_test_asserts_do_not_drive_the_grade_to_f(sf, settings, tmp_path):
    body = "".join(f"def test_{i}():\n    assert {i} == {i}\n" for i in range(150))
    files = {
        "app.py": b"def add(a, b):\n    assert a is not None\n    return a + b\n",
        "tests/test_app.py": body.encode(),
        "tests/test_more.py": body.encode(),  # 300 asserts under tests/
        "test_root.py": body.encode(),
        "conftest.py": b"def test_x():\n    assert True\n",
        "pkg/widget_test.py": body.encode(),
    }
    scan_id = _seed(sf, make_zip(tmp_path, files))
    run_scan(scan_id, sf, settings, CancelToken())
    scan, _, _, findings, _ = _load(sf, scan_id)
    assert scan.status == "done"
    assert [(f.rule_id, f.file) for f in findings if f.rule_id == "B101"] == [("B101", "app.py")]
    assert json.loads(scan.summary_json)["grade"] in ("A", "B")


def _asserts(n: int) -> bytes:
    # varied lines: a repeated one would trip the archive's compression-ratio limit
    return "".join(f"assert value_{i} > {i * 7919 % 1000}\n" for i in range(n)).encode()


@needs_bandit
def test_run_scan_with_20000_asserts_is_bounded_and_fast(sf, settings, tmp_path, monkeypatch):
    archive = make_zip(tmp_path, {"big.py": _asserts(20000)})
    scan_id = _seed(sf, archive)
    timings: dict[str, float] = {}
    real = pipeline.normalize_bandit

    def timed(*a, **k):
        started = time.perf_counter()
        try:
            return real(*a, **k)
        finally:
            timings["normalise"] = time.perf_counter() - started

    monkeypatch.setattr(pipeline, "normalize_bandit", timed)
    run_scan(scan_id, sf, settings, CancelToken())
    scan, _, _, findings, _ = _load(sf, scan_id)
    assert scan.status == "done"
    assert timings["normalise"] < 3.0, timings
    assert len([f for f in findings if f.rule_id == "B101"]) == 200
    [note] = [f for f in findings if f.category == "meta"]
    assert note.title == "19800 more findings not shown (limit reached)"
    assert json.loads(note.evidence_json)["dropped"] == 19800
    assert json.loads(scan.summary_json)["total"] == 201


def _write_bandit_json(ws, n: int) -> None:
    results = [
        {
            "test_id": "B101",
            "test_name": "assert_used",
            "issue_severity": "LOW",
            "issue_confidence": "HIGH",
            "issue_text": "Use of assert detected.",
            "filename": str(ws.src / "big.py"),
            "line_number": i,
            "line_range": [i],
            "code": f"{i} assert x\n",
            "issue_cwe": {"id": 703},
            "more_info": "",
        }
        for i in range(1, n + 1)
    ]
    (ws.scratch / "bandit.json").write_text(json.dumps({"results": results, "errors": []}))


def _fake_bandit_writing(n: int, *, set_cancel: bool = False):
    def fake(ws, settings_, cancel, test_ids=None, **_kw):
        _write_bandit_json(ws, n)
        if set_cancel:
            cancel.set()  # arrives after Bandit exited: only the normalise loop can notice it
        return ProcResult(returncode=0, stdout=b"", stderr=b"", duration_s=0.1), (
            ws.scratch / "bandit.json"
        )

    return fake


def test_run_scan_cancel_during_normalise_ends_cancelled(sf, settings, tmp_path, monkeypatch):
    archive = make_zip(tmp_path, {"big.py": _asserts(600)})
    scan_id = _seed(sf, archive)
    monkeypatch.setattr(pipeline, "run_bandit", _fake_bandit_writing(600, set_cancel=True))
    called = {"persist": False}

    def persist_spy(sf_, scan_id_, drafts, **kw):
        called.update(persist=called["persist"] or bool(drafts))
        return real_persist(sf_, scan_id_, drafts, **kw)

    real_persist = pipeline.persist_drafts
    monkeypatch.setattr(pipeline, "persist_drafts", persist_spy)
    run_scan(scan_id, sf, settings, CancelToken())
    scan, _, events, findings, _ = _load(sf, scan_id)
    assert scan.status == "cancelled" and scan.phase == "bandit" and findings == []
    assert events[-1].message == "Cancelled by user" and called["persist"] is False


def test_run_scan_cancel_during_persist_ends_cancelled_with_nothing_written(
    sf, settings, tmp_path, monkeypatch
):
    archive = make_zip(tmp_path, {"big.py": _asserts(5)})
    scan_id = _seed(sf, archive)
    token = CancelToken()
    monkeypatch.setattr(pipeline, "run_bandit", _fake_bandit_writing(5))
    real_persist = pipeline.persist_drafts

    def cancel_then_persist(*a, **k):
        token.set()  # between the normalise loop and the persist loop
        return real_persist(*a, **k)

    monkeypatch.setattr(pipeline, "persist_drafts", cancel_then_persist)
    run_scan(scan_id, sf, settings, token)
    scan, _, _, findings, _ = _load(sf, scan_id)
    assert scan.status == "cancelled" and scan.phase == "bandit" and findings == []


def test_run_scan_oversized_bandit_json_is_not_read_and_marks_partial(
    sf, settings, tmp_path, monkeypatch
):
    archive = make_zip(tmp_path, {"app.py": b"x = 1\n"})
    scan_id = _seed(sf, archive)
    monkeypatch.setattr(pipeline, "MAX_BANDIT_JSON_BYTES", 1024)

    def fake(ws, settings_, cancel, test_ids=None, **_kw):
        (ws.scratch / "bandit.json").write_text(" " * 4096)
        return ProcResult(returncode=0, stdout=b"", stderr=b"", duration_s=0.1), (
            ws.scratch / "bandit.json"
        )

    monkeypatch.setattr(pipeline, "run_bandit", fake)
    monkeypatch.setattr(
        pipeline,
        "parse_bandit_output",
        lambda *a: pytest.fail("an oversized file must not be read"),
    )
    run_scan(scan_id, sf, settings, CancelToken())
    scan, _, _, findings, _ = _load(sf, scan_id)
    assert scan.status == "done" and findings == []
    summary = json.loads(scan.summary_json)
    assert summary["coverage"]["injection"] == "partial"
    assert any("limit" in e and "not read" in e for e in summary["scanner_errors"])


def test_pipeline_bandit_json_limit_is_64_mib():
    assert pipeline.MAX_BANDIT_JSON_BYTES == 64 * 1024 * 1024


def test_run_scan_targeted_keeps_the_limit_note(sf, settings, tmp_path, monkeypatch):
    archive = make_zip(tmp_path, {"big.py": _asserts(300)})
    scan_id = _seed(sf, archive, mode="targeted", categories=["injection"])
    monkeypatch.setattr(pipeline, "run_bandit", _fake_bandit_writing(300))
    run_scan(scan_id, sf, settings, CancelToken())
    scan, _, _, findings, _ = _load(sf, scan_id)
    assert scan.status == "done"
    assert [f.category for f in findings] == ["meta"]  # the B101 rows are not in the selection
    assert findings[0].title == "100 more findings not shown (limit reached)"


def _summary(sf, scan_id) -> dict:
    return json.loads(_load(sf, scan_id)[0].summary_json)


def test_run_scan_bandit_unavailable_has_no_grade(sf, settings, tmp_path, no_analyzer_files):
    caps = dict(CAPS_OK, bandit={"available": False, "version": None})
    settings.capabilities_path.write_text(json.dumps(caps), encoding="utf-8")
    scan_id = _seed(sf, zip_project(tmp_path, FIXTURE_PROJECTS / "flask-vibe"))
    run_scan(scan_id, sf, settings, CancelToken())
    summary = _summary(sf, scan_id)
    assert summary["grade"] is None and summary["incomplete"] is True


def test_run_scan_timeout_without_json_is_skipped_and_has_no_grade(
    sf, settings, tmp_path, monkeypatch, no_analyzer_files
):
    scan_id = _seed(sf, zip_project(tmp_path, FIXTURE_PROJECTS / "flask-vibe"))

    def fake(ws, settings_, cancel, test_ids=None, **_kw):
        return ProcResult(
            returncode=None, stdout=b"", stderr=b"", duration_s=600.0, timed_out=True
        ), ws.scratch / "bandit.json"

    monkeypatch.setattr(pipeline, "run_bandit", fake)
    run_scan(scan_id, sf, settings, CancelToken())
    summary = _summary(sf, scan_id)
    assert summary["coverage"]["injection"] == "skipped"
    assert summary["grade"] is None and summary["incomplete"] is True
    assert any("timed out" in e for e in summary["scanner_errors"])
    assert not any("produced no output" in e for e in summary["scanner_errors"])


def test_run_scan_memory_kill_without_json_is_skipped(
    sf, settings, tmp_path, monkeypatch, no_analyzer_files
):
    scan_id = _seed(sf, zip_project(tmp_path, FIXTURE_PROJECTS / "flask-vibe"))

    def fake(ws, settings_, cancel, test_ids=None, **_kw):
        return ProcResult(
            returncode=None, stdout=b"", stderr=b"", duration_s=3.0, killed_for_memory=True
        ), ws.scratch / "bandit.json"

    monkeypatch.setattr(pipeline, "run_bandit", fake)
    run_scan(scan_id, sf, settings, CancelToken())
    summary = _summary(sf, scan_id)
    assert summary["coverage"]["injection"] == "skipped" and summary["grade"] is None


def test_run_scan_invalid_bandit_output_is_partial_and_has_no_grade(
    sf, settings, tmp_path, monkeypatch, no_analyzer_files
):
    scan_id = _seed(sf, zip_project(tmp_path, FIXTURE_PROJECTS / "flask-vibe"))

    def fake(ws, settings_, cancel, test_ids=None, **_kw):
        (ws.scratch / "bandit.json").write_text("{not json")
        return ProcResult(returncode=0, stdout=b"", stderr=b"", duration_s=0.1), (
            ws.scratch / "bandit.json"
        )

    monkeypatch.setattr(pipeline, "run_bandit", fake)
    run_scan(scan_id, sf, settings, CancelToken())
    summary = _summary(sf, scan_id)
    assert summary["coverage"]["injection"] == "partial"
    assert summary["grade"] is None and summary["incomplete"] is True


def test_run_scan_targeted_without_bandit_tests_has_no_grade(sf, settings, tmp_path):
    archive = zip_project(tmp_path, FIXTURE_PROJECTS / "flask-vibe")
    scan_id = _seed(sf, archive, mode="targeted", categories=["mfa", "rate_limit"])
    run_scan(scan_id, sf, settings, CancelToken())
    summary = _summary(sf, scan_id)
    assert summary["grade"] is not None and summary["incomplete"] is False


def test_run_scan_all_python_files_skipped_is_skipped_with_a_reason(
    sf, settings, tmp_path, monkeypatch
):
    big = "".join(f"v{i} = {i * i}\n" for i in range(110000)).encode()  # > 1 MiB inventory cap
    scan_id = _seed(sf, make_zip(tmp_path, {"a.py": b"\x00\x01binary.py", "pkg/b.py": big}))
    monkeypatch.setattr(pipeline, "run_bandit", lambda *a, **k: pytest.fail("must not run"))
    run_scan(scan_id, sf, settings, CancelToken())
    scan, _, _, _, files = _load(sf, scan_id)
    assert scan.status == "done"
    reasons = {f.rel_path: f.skipped_reason for f in files if f.rel_path.endswith(".py")}
    assert reasons == {"a.py": "binary", "pkg/b.py": "too_large"}
    summary = json.loads(scan.summary_json)
    assert summary["coverage"]["injection"] == "skipped"
    assert summary["grade"] is None and summary["incomplete"] is True
    assert any("skipped" in e and "Python file" in e for e in summary["scanner_errors"])


@needs_bandit
def test_run_scan_with_a_grade_is_not_incomplete(sf, settings, tmp_path):
    scan_id = _seed(sf, zip_project(tmp_path, FIXTURE_PROJECTS / "clean-control"))
    run_scan(scan_id, sf, settings, CancelToken())
    summary = _summary(sf, scan_id)
    assert summary["incomplete"] is False and summary["grade"] in ("A", "B")


def test_run_scan_shutdown_reason_fails_the_scan_instead_of_cancelling(sf, settings, tmp_path):
    scan_id = _seed(sf, zip_project(tmp_path, FIXTURE_PROJECTS / "flask-vibe"))
    token = CancelToken()
    token.set("shutdown")
    run_scan(scan_id, sf, settings, token)
    scan, _, events, _, _ = _load(sf, scan_id)
    assert scan.status == "failed" and scan.error_text == pipeline.INTERRUPTED_TEXT
    assert events[-1].level == "error" and "Upload the project again" in events[-1].message


def test_run_scan_ends_quietly_when_the_row_vanishes_during_extract(
    sf, settings, tmp_path, monkeypatch
):
    scan_id = _seed(sf, zip_project(tmp_path, FIXTURE_PROJECTS / "flask-vibe"))
    real_extract = pipeline.extract

    def extract_then_delete_row(*a, **k):
        stats = real_extract(*a, **k)
        with sf() as s:
            s.delete(s.get(Scan, scan_id))
            s.commit()
        return stats

    monkeypatch.setattr(pipeline, "extract", extract_then_delete_row)
    run_scan(scan_id, sf, settings, CancelToken())  # must not raise
    with sf() as s:
        assert s.get(Scan, scan_id) is None
    assert not any(settings.ws_dir.iterdir())  # the orphaned workspace was removed


def test_run_scan_ends_quietly_when_the_row_vanishes_before_the_summary(
    sf, settings, tmp_path, monkeypatch
):
    scan_id = _seed(sf, make_zip(tmp_path, {"index.js": b"1\n"}))
    real_persist = pipeline.persist_drafts

    def persist_then_delete_row(*a, **k):
        result = real_persist(*a, **k)
        with sf() as s:
            for model in (Finding, ScanEvent, ScanFile):
                for row in s.scalars(select(model).where(model.scan_id == scan_id)).all():
                    s.delete(row)
            s.delete(s.get(Scan, scan_id))
            s.commit()
        return result

    monkeypatch.setattr(pipeline, "persist_drafts", persist_then_delete_row)
    run_scan(scan_id, sf, settings, CancelToken())  # must not raise or resurrect the row
    with sf() as s:
        assert s.get(Scan, scan_id) is None
    assert not any(settings.ws_dir.iterdir())


def test_a_cancelled_scan_whose_row_was_deleted_leaves_no_workspace(
    sf, settings, tmp_path, monkeypatch
):
    """R48: a bulk or project delete flags a running scan, then deletes its rows at once."""
    scan_id = _seed(sf, make_zip(tmp_path, {"index.js": b"1\n"}))
    token = CancelToken()
    real_inventory = pipeline._phase_inventory

    def inventory_then_bulk_delete(*a, **k):
        files = real_inventory(*a, **k)
        token.set()
        with sf() as s:
            for model in (Finding, ScanEvent, ScanFile):
                for row in s.scalars(select(model).where(model.scan_id == scan_id)).all():
                    s.delete(row)
            s.delete(s.get(Scan, scan_id))
            s.commit()
        return files

    monkeypatch.setattr(pipeline, "_phase_inventory", inventory_then_bulk_delete)
    run_scan(scan_id, sf, settings, token)  # must not raise or resurrect the row
    with sf() as s:
        assert s.get(Scan, scan_id) is None
    assert not any(settings.ws_dir.iterdir())


def test_finish_on_a_missing_row_is_a_noop(sf):
    pipeline._finish(sf, "does-not-exist", "failed", "x")  # must not raise


def test_relativise_error_strips_the_src_prefix_in_every_spelling(tmp_path):
    src = tmp_path / "ws" / "src"
    src.mkdir(parents=True)
    text = f"{src}/pkg/a.py: bad; also {src.resolve()}/b.py and {str(src).replace('/', chr(92))}"
    out = pipeline.relativise_error(text, src)
    assert out.startswith("pkg/a.py: bad; also b.py")
    assert str(src.resolve()) not in out
    assert pipeline.relativise_error("no paths here", src) == "no paths here"
    assert pipeline.relativise_error("/elsewhere/c.py: x", src) == "/elsewhere/c.py: x"


def test_relativise_error_reports_posix_separators_and_hides_the_bare_src_path(tmp_path):
    src = tmp_path / "ws" / "src"
    src.mkdir(parents=True)
    backslashed = str(src).replace("/", "\\")
    text = f"{backslashed}\\legacy\\old_print.py: bad syntax; root is {src} (not {src}2/x.py)"
    out = pipeline.relativise_error(text, src)
    assert out == f"legacy/old_print.py: bad syntax; root is . (not {src}2/x.py)"


@needs_bandit
def test_run_scan_finds_jinja2_autoescape_off_as_xss(sf, settings, tmp_path):
    src = b"import jinja2\n\n\ndef render(t):\n    return jinja2.Environment(autoescape=False).from_string(t)\n"
    scan_id = _seed(sf, make_zip(tmp_path, {"views.py": src}))
    run_scan(scan_id, sf, settings, CancelToken())
    scan, _, _, findings, _ = _load(sf, scan_id)
    assert scan.status == "done"
    assert [(f.rule_id, f.category) for f in findings if f.rule_id == "B701"] == [
        ("B701", "xss_csrf_ssrf")
    ]
    assert json.loads(scan.summary_json)["coverage"]["xss_csrf_ssrf"] == "ran"


@needs_bandit
def test_run_scan_targeted_xss_runs_bandit_and_is_graded(sf, settings, tmp_path):
    src = b"import jinja2\n\n\ndef render(t):\n    return jinja2.Environment(autoescape=False).from_string(t)\n"
    scan_id = _seed(
        sf, make_zip(tmp_path, {"views.py": src}), mode="targeted", categories=["xss_csrf_ssrf"]
    )
    run_scan(scan_id, sf, settings, CancelToken())
    summary = _summary(sf, scan_id)
    assert summary["by_category"] == {"xss_csrf_ssrf": 1}
    assert summary["coverage"]["xss_csrf_ssrf"] == "ran" and summary["grade"] is not None


def _reasons(sf, scan_id) -> dict:
    return _summary(sf, scan_id)["coverage_reasons"]


def test_coverage_reason_bandit_unavailable(sf, settings, tmp_path):
    caps = dict(CAPS_OK, bandit={"available": False, "version": None})
    settings.capabilities_path.write_text(json.dumps(caps), encoding="utf-8")
    scan_id = _seed(sf, zip_project(tmp_path, FIXTURE_PROJECTS / "flask-vibe"))
    run_scan(scan_id, sf, settings, CancelToken())
    assert _reasons(sf, scan_id)["injection"] == "scanner_unavailable"
    assert _summary(sf, scan_id)["files_scanned"] == 0


def test_coverage_reason_no_python_files(sf, settings, tmp_path):
    scan_id = _seed(sf, make_zip(tmp_path, {"index.js": b"1\n"}))
    run_scan(scan_id, sf, settings, CancelToken())
    reasons = _reasons(sf, scan_id)
    # the JavaScript file is readable, but Semgrep (the only detector for it) is unavailable here
    assert reasons["injection"] == "semgrep_unavailable"
    assert reasons["email_auth"] == "not_applicable"
    assert _summary(sf, scan_id)["files_scanned"] == 0
    other = _seed(sf, make_zip(tmp_path, {"blob.bin": b"\x00\x01" * 64}, name="b.zip"))
    run_scan(other, sf, settings, CancelToken())
    assert _reasons(sf, other)["injection"] == "no_python_files"  # nothing Semgrep could read


def test_coverage_reason_all_python_files_skipped(sf, settings, tmp_path, monkeypatch):
    monkeypatch.setattr(pipeline, "run_bandit", lambda *a, **k: pytest.fail("must not run"))
    scan_id = _seed(sf, make_zip(tmp_path, {"a.py": b"\x00\x01binary"}))
    run_scan(scan_id, sf, settings, CancelToken())
    assert _reasons(sf, scan_id)["injection"] == "all_files_skipped"


def test_coverage_reason_no_output_after_a_timeout(sf, settings, tmp_path, monkeypatch):
    def fake(ws, settings_, cancel, test_ids=None, **_kw):
        return ProcResult(
            returncode=None, stdout=b"", stderr=b"", duration_s=600.0, timed_out=True
        ), ws.scratch / "bandit.json"

    monkeypatch.setattr(pipeline, "run_bandit", fake)
    scan_id = _seed(sf, zip_project(tmp_path, FIXTURE_PROJECTS / "flask-vibe"))
    run_scan(scan_id, sf, settings, CancelToken())
    assert _reasons(sf, scan_id)["injection"] == "no_output"


def test_coverage_reason_targeted_without_bandit_tests(sf, settings, tmp_path):
    archive = zip_project(tmp_path, FIXTURE_PROJECTS / "flask-vibe")
    scan_id = _seed(sf, archive, mode="targeted", categories=["mfa", "rate_limit"])
    run_scan(scan_id, sf, settings, CancelToken())
    reasons = _reasons(sf, scan_id)
    assert "mfa" not in reasons and "rate_limit" not in reasons
    assert reasons["injection"] == "targeted_excluded"


@needs_bandit
def test_coverage_reasons_leave_out_categories_that_ran(sf, settings, tmp_path):
    scan_id = _seed(sf, make_zip(tmp_path, {"a.py": b"x = 1\n"}))
    run_scan(scan_id, sf, settings, CancelToken())
    reasons = _reasons(sf, scan_id)
    assert "injection" not in reasons and reasons["mfa"] == "no_framework_detected"
    assert _summary(sf, scan_id)["files_scanned"] == 1


def test_summary_files_scanned_counts_the_python_files_handed_to_bandit(
    sf, settings, tmp_path, monkeypatch
):
    def fake(ws, settings_, cancel, test_ids=None, **_kw):  # Bandit started, then died without JSON
        return ProcResult(returncode=1, stdout=b"", stderr=b"boom", duration_s=0.1), (
            ws.scratch / "bandit.json"
        )

    monkeypatch.setattr(pipeline, "run_bandit", fake)
    files = {"a.py": b"x = 1\n", "pkg/b.py": b"y = 2\n", "index.js": b"1\n"}
    scan_id = _seed(sf, make_zip(tmp_path, files))
    run_scan(scan_id, sf, settings, CancelToken())
    summary = _summary(sf, scan_id)
    assert summary["files_scanned"] == 2 and summary["coverage_reasons"]["injection"] == "no_output"


def test_summary_by_status_counts_the_new_findings(sf, settings, tmp_path):
    files = {"app.js": b"x\n", "vendor/inner.zip": b"PK\x05\x06" + b"\x00" * 18}
    first = _seed(sf, make_zip(tmp_path, files, name="one.zip"))
    run_scan(first, sf, settings, CancelToken())
    assert _summary(sf, first)["by_status"] == {
        "open": 1,
        "confirmed": 0,
        "fixed": 0,
        "false_positive": 0,
        "accepted_risk": 0,
        "dismissed": 0,
    }


def test_summary_by_status_counts_after_carry_forward(sf, settings, tmp_path):
    pid = seed_project(sf, "p")
    files = {"app.js": b"x\n", "vendor/inner.zip": b"PK\x05\x06" + b"\x00" * 18}
    first = _seed(sf, make_zip(tmp_path, files, name="one.zip"), project_id=pid)
    run_scan(first, sf, settings, CancelToken())
    assert _summary(sf, first)["by_status"] == {
        "open": 1,
        "confirmed": 0,
        "fixed": 0,
        "false_positive": 0,
        "accepted_risk": 0,
        "dismissed": 0,
    }
    with sf() as s:
        s.scalars(select(Finding).where(Finding.scan_id == first)).one().status = "dismissed"
        s.commit()
    second = _seed(sf, make_zip(tmp_path, files, name="two.zip"), project_id=pid)
    run_scan(second, sf, settings, CancelToken())
    by_status = _summary(sf, second)["by_status"]
    assert by_status["dismissed"] == 1 and by_status["open"] == 0


def test_run_scan_carries_triage_after_the_summary_and_before_done(
    sf, settings, tmp_path, monkeypatch
):
    seen = []
    real = pipeline.carry_forward

    def spy(s, scan_id, now, coverage, *, scanners, **kw):
        row = s.get(Scan, scan_id)
        seen.append((row.status, json.loads(row.summary_json).get("total"), coverage["injection"]))
        return real(s, scan_id, now, coverage, scanners=scanners, **kw)

    monkeypatch.setattr(pipeline, "carry_forward", spy)
    archive = make_zip(tmp_path, {"index.js": b"console.log(1)\n"})
    scan_id = _seed(sf, archive, project_id=seed_project(sf, "p"))
    run_scan(scan_id, sf, settings, CancelToken())
    assert seen == [("running", 0, "skipped")]
    assert _load(sf, scan_id)[0].status == "done"


def test_run_scan_keeps_a_dismissed_finding_dismissed_on_rescan(sf, settings, tmp_path):
    pid = seed_project(sf, "p")
    files = {"app.js": b"x\n", "vendor/inner.zip": b"PK\x05\x06" + b"\x00" * 18}
    first = _seed(sf, make_zip(tmp_path, files, name="one.zip"), project_id=pid)
    run_scan(first, sf, settings, CancelToken())
    with sf() as s:
        nested = s.scalars(select(Finding).where(Finding.scan_id == first)).one()
        nested.status = "dismissed"
        s.commit()
    second = _seed(sf, make_zip(tmp_path, files, name="two.zip"), project_id=pid)
    run_scan(second, sf, settings, CancelToken())
    (row,) = _load(sf, second)[3]
    assert row.rule_id == "vibescan.meta.nested_archive" and row.status == "dismissed"


def test_run_scan_reaches_100_only_at_done(sf, settings, tmp_path):
    scan_id = _seed(sf, make_zip(tmp_path, {"README.md": b"# hi\n"}))
    run_scan(scan_id, sf, settings, CancelToken())
    scan, _, events, _, _ = _load(sf, scan_id)
    pcts = [e.progress_pct for e in events if e.progress_pct is not None]
    assert pcts == sorted(pcts) and pcts[-1] == 100 and pcts.count(100) == 1
    assert (events[-1].phase, scan.status, scan.phase, scan.progress_pct) == (
        "done",
        "done",
        "done",
        100,
    )


def _readme_scan(sf, tmp_path):
    return _seed(sf, make_zip(tmp_path, {"README.md": b"# hi\n"}))  # Bandit has nothing: fast


def test_hooks_run_after_the_scan_is_done(sf, settings, tmp_path):
    seen = {}

    async def probe(ctx):
        with ctx.session_factory() as s:
            row = s.get(Scan, ctx.scan_id)
            seen.update(
                status=row.status, pct=row.progress_pct, summary=json.loads(row.summary_json)
            )
        await asyncio.to_thread(ctx.events.log, "ai_triage", "AI queued", pct=50)

    hooks.register_after_summary("probe", probe)
    scan_id = _readme_scan(sf, tmp_path)
    run_scan(scan_id, sf, settings, CancelToken())
    scan, _, events, _, _ = _load(sf, scan_id)
    assert (seen["status"], seen["pct"]) == ("done", 100) and "by_status" in seen["summary"]
    assert [(e.phase, e.progress_pct) for e in events[-2:]] == [("done", 100), ("ai_triage", None)]
    assert (scan.status, scan.phase, scan.progress_pct) == ("done", "done", 100)
    assert json.loads(scan.diagnostics_json)["hooks"]["probe"]["status"] == "ok"


def test_a_failing_hook_still_ends_the_scan_done(sf, settings, tmp_path):
    async def boom(ctx):
        raise RuntimeError("nope")

    hooks.register_after_summary("boom", boom)
    scan_id = _readme_scan(sf, tmp_path)
    run_scan(scan_id, sf, settings, CancelToken())
    scan, _, events, _, _ = _load(sf, scan_id)
    assert scan.status == "done" and scan.error_text is None
    assert any(e.level == "warn" and e.message == "boom failed: RuntimeError: nope" for e in events)


def test_cancel_during_hooks_finishes_done(sf, settings, tmp_path):
    async def stop_me(ctx):
        ctx.cancel.set()  # what POST /cancel or ai-cancel does while a hook runs

    async def later(ctx):
        raise AssertionError("must not run")

    hooks.register_after_summary("stop_me", stop_me)
    hooks.register_after_summary("later", later)
    scan_id = _readme_scan(sf, tmp_path)
    run_scan(scan_id, sf, settings, CancelToken())
    scan, *_ = _load(sf, scan_id)
    assert (scan.status, scan.progress_pct) == ("done", 100)
    assert json.loads(scan.diagnostics_json)["hooks"]["later"]["status"] == "skipped"


def test_cancel_inside_the_summary_transaction_still_ends_done(sf, settings, tmp_path, monkeypatch):
    token = CancelToken()
    real = pipeline.carry_forward

    def carry_and_cancel(*args, **kwargs):
        token.set()
        return real(*args, **kwargs)

    async def never(ctx):
        raise AssertionError("must not run")

    monkeypatch.setattr(pipeline, "carry_forward", carry_and_cancel)
    hooks.register_after_summary("never", never)
    scan_id = _readme_scan(sf, tmp_path)
    run_scan(scan_id, sf, settings, token)
    scan, *_ = _load(sf, scan_id)
    assert scan.status == "done"
    assert json.loads(scan.diagnostics_json)["hooks"]["never"]["status"] == "skipped"


VULN = b"import subprocess\nsubprocess.call(cmd, shell=True)\npassword = 'hunter2'\n"


def _record_progress(monkeypatch) -> list[tuple[str | None, int]]:
    seen: list[tuple[str | None, int]] = []
    real = events_mod.ScanEvents.progress

    def spy(self, pct, *, phase=None, force=False):
        real(self, pct, phase=phase, force=force)
        seen.append((self.phase, self.pct))

    monkeypatch.setattr(events_mod.ScanEvents, "progress", spy)
    return seen


@needs_bandit
def test_meta_rows_are_stored_before_bandit_rows_and_all_are_v2(sf, settings, tmp_path):
    archive = make_zip(tmp_path, {".semgrepignore": b"*\n", "app.py": VULN})
    scan_id = _seed(sf, archive)
    run_scan(scan_id, sf, settings, CancelToken())
    _, _, _, findings, _ = _load(sf, scan_id)
    meta = [f.id for f in findings if f.source_tool == "analyzer"]
    bandit = [f.id for f in findings if f.source_tool == "bandit"]
    assert meta and bandit and max(meta) < min(bandit)
    assert all(f.fingerprint.startswith("2:") for f in findings)


@needs_bandit
def test_finding_events_point_at_rows_that_exist(sf, settings, tmp_path):
    scan_id = _seed(sf, make_zip(tmp_path, {"app.py": VULN}))
    run_scan(scan_id, sf, settings, CancelToken())
    _, _, events, findings, _ = _load(sf, scan_id)
    announced = [e for e in events if e.type == "finding"]
    assert announced and {e.finding_id for e in announced} <= {f.id for f in findings}
    assert all(
        e.severity in ("critical", "high", "medium") and e.phase == "scan" for e in announced
    )


@needs_bandit
def test_progress_never_decreases_and_stays_in_its_bands(sf, settings, tmp_path, monkeypatch):
    seen = _record_progress(monkeypatch)
    scan_id = _seed(sf, make_zip(tmp_path, {"app.py": VULN}))
    run_scan(scan_id, sf, settings, CancelToken())
    scan, _, events, _, _ = _load(sf, scan_id)
    pcts = [e.progress_pct for e in events if e.progress_pct is not None]
    assert pcts == sorted(pcts) and pcts[-1] == 100 and max(pcts[:-1]) <= 99
    bandit_pcts = [e.progress_pct for e in events if e.phase == "bandit" and e.progress_pct]
    assert bandit_pcts and all(12 <= p <= 76 for p in bandit_pcts)
    summary_pcts = [e.progress_pct for e in events if e.phase == "summary" and e.progress_pct]
    assert summary_pcts and all(p >= 84 for p in summary_pcts)
    assert [p for _, p in seen] == sorted(p for _, p in seen) and scan.progress_pct == 100


@needs_bandit
def test_cancel_during_bandit_deletes_the_meta_rows_already_stored(
    sf, settings, tmp_path, monkeypatch
):
    archive = make_zip(tmp_path, {".semgrepignore": b"*\n", "app.py": VULN})
    scan_id = _seed(sf, archive)
    token = CancelToken()
    real = pipeline.run_bandit

    def cancel_then_run(*a, **kw):
        token.set()
        return real(*a, **kw)

    monkeypatch.setattr(pipeline, "run_bandit", cancel_then_run)
    run_scan(scan_id, sf, settings, token)
    scan, _, _, findings, _ = _load(sf, scan_id)
    assert scan.status == "cancelled" and findings == []


@needs_bandit
def test_a_failure_after_rows_were_stored_deletes_them_and_keeps_bandit_diagnostics(
    sf, settings, tmp_path, monkeypatch
):
    def boom(*_a, **_k):
        raise RuntimeError("boom")

    monkeypatch.setattr(pipeline, "carry_forward", boom)
    scan_id = _seed(sf, make_zip(tmp_path, {"app.py": VULN}))
    run_scan(scan_id, sf, settings, CancelToken())
    scan, _, _, findings, _ = _load(sf, scan_id)
    diag = json.loads(scan.diagnostics_json)["bandit"]
    assert scan.status == "failed" and findings == []
    assert diag["status"] == "ran" and diag["skip_code"] is None and diag["files_scanned"] == 1


@needs_bandit
def test_summary_has_languages_by_tool_and_carry(sf, settings, tmp_path):
    scan_id = _seed(sf, make_zip(tmp_path, {"app.py": VULN, "web/x.js": b"x = 1\n"}))
    run_scan(scan_id, sf, settings, CancelToken())
    summary = json.loads(_load(sf, scan_id)[0].summary_json)
    assert summary["languages"]["python"]["status"] == "ran"
    assert summary["languages"]["javascript"]["status"] == "not_scanned"
    assert summary["by_tool"]["bandit"] >= 1 and summary["carry"]["previous_scan_id"] is None
    assert summary["coverage_reasons"]["api_auth"] == "no_framework_detected"


@needs_bandit
def test_rescan_after_inserting_blank_lines_keeps_triage(sf, settings, tmp_path):  # acceptance 5
    pid = seed_project(sf, "flask-vibe")
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    first = _seed(sf, zip_project(tmp_path / "a", FIXTURE_PROJECTS / "flask-vibe"), project_id=pid)
    run_scan(first, sf, settings, CancelToken())
    with sf() as s:
        for f in s.scalars(select(Finding).where(Finding.scan_id == first)):
            f.status = "false_positive"
        s.commit()
    moved = tmp_path / "moved"
    shutil.copytree(FIXTURE_PROJECTS / "flask-vibe", moved)
    app_py = moved / "app.py"
    app_py.write_text("\n" * 10 + app_py.read_text(encoding="utf-8"), encoding="utf-8")
    second = _seed(sf, zip_project(tmp_path / "b", moved), project_id=pid)
    run_scan(second, sf, settings, CancelToken())
    _, _, _, findings, _ = _load(sf, second)
    assert findings and all(f.status in CARRY_STATUSES for f in findings if f.category != "meta")
    assert json.loads(_load(sf, second)[0].summary_json)["carry"]["resolved"] == 0
