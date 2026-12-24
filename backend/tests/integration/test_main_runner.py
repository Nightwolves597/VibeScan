import threading

from fastapi.testclient import TestClient

from app.jobs.runner import INTERRUPTED_TEXT, JobRunner
from app.main import create_app
from tests.helpers import stamp_schema_version


def test_lifespan_starts_and_stops_the_runner(app, client):
    runner = app.state.runner
    assert isinstance(runner, JobRunner)
    assert runner._task is not None and not runner._task.done()  # worker alive while serving


def test_runner_is_stopped_after_lifespan_exit(settings):
    with TestClient(create_app(settings), base_url="http://127.0.0.1") as c:
        runner = c.app.state.runner
        assert runner._task is not None
    assert runner._task is None  # stop() ran on shutdown


def test_no_runner_when_schema_mismatch(settings):
    stamp_schema_version(settings.db_path, 99)
    with TestClient(create_app(settings), base_url="http://127.0.0.1") as c:
        assert c.app.state.schema_ok is False
        assert c.app.state.runner is None
        assert c.get("/api/nowhere").status_code == 404  # still serving


def test_server_shutdown_mid_scan_records_failed_with_run_again_hint(
    settings, tmp_path, monkeypatch
):
    """Ctrl-C while Bandit runs: the scan is failed (with a hint), never 'Cancelled by user'."""
    from sqlalchemy import select

    from app.db.models import Scan, ScanEvent
    from app.db.session import SessionFactory, make_engine
    from app.jobs import pipeline
    from app.jobs.procs import ProcResult
    from tests.conftest import FIXTURE_PROJECTS
    from tests.helpers import zip_project

    in_bandit = threading.Event()

    def blocking_bandit(ws, settings_, cancel, test_ids=None, **_kw):
        in_bandit.set()
        assert cancel.wait(10), "the shutdown never reached the scan"
        return ProcResult(
            returncode=None, stdout=b"", stderr=b"", duration_s=0.1, cancelled=True
        ), ws.scratch / "bandit.json"

    monkeypatch.setattr(pipeline, "run_bandit", blocking_bandit)
    archive = zip_project(tmp_path, FIXTURE_PROJECTS / "flask-vibe")
    with TestClient(
        create_app(settings), base_url="http://127.0.0.1", headers={"X-VibeScan": "1"}
    ) as c:
        with archive.open("rb") as fh:
            up = c.post("/api/uploads", files={"file": (archive.name, fh, "application/zip")})
        scan_id = c.post(
            "/api/scans", json={"upload_id": up.json()["upload_id"], "mode": "full"}
        ).json()["scan_id"]
        assert in_bandit.wait(10)
    engine = make_engine(settings.db_path)
    try:
        with SessionFactory(engine)() as s:
            scan = s.get(Scan, scan_id)
            events = s.scalars(select(ScanEvent).where(ScanEvent.scan_id == scan_id)).all()
    finally:
        engine.dispose()
    assert scan.status == "failed" and scan.phase == "bandit" and scan.finished_at is not None
    assert scan.error_text == INTERRUPTED_TEXT
    assert "Upload the project again" in events[-1].message and events[-1].level == "error"
    assert not any(e.message == "Cancelled by user" for e in events)
