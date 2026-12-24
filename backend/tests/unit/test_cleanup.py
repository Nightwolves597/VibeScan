"""R49: the workspace retention sweep and the guarded removals it shares with the deletes."""

import os
import time
from datetime import timedelta

import pytest
from sqlalchemy import select

from app.db.models import AiRun, Scan, ScanEvent, utcnow
from app.db.session import SessionFactory, init_db, make_engine
from app.db.settings_store import write_settings
from app.jobs import cleanup
from tests.seed import seed_scan

# Workspace names the code creates are 8 hex characters (ids.short_id).
_HEX = {
    name: f"{i:08x}"
    for i, name in enumerate(
        [
            "old",
            "failed",
            "fresh",
            "kept",
            "busy",
            "running",
            "gone",
            "used",
            "cancelled",
            "locked",
            "nulled",
            "raced",
            "a",
            "b",
        ],
        start=0xA0,
    )
}


@pytest.fixture
def sf(settings):
    settings.ensure_dirs()
    engine = make_engine(settings.db_path)
    init_db(engine)
    return SessionFactory(engine)


def _finished(sf, settings, name, *, hours_ago, status="done"):
    name = _HEX.get(name, name)
    sid = seed_scan(sf, None, status=status)
    ws = settings.ws_dir / name
    (ws / "src").mkdir(parents=True)
    (ws / "src" / "a.py").write_text("x = 1\n", encoding="utf-8")
    with sf() as s:
        scan = s.get(Scan, sid)
        scan.workspace_path = str(ws)
        scan.finished_at = utcnow() - timedelta(hours=hours_ago)
        s.commit()
    return sid, ws


def _age(path, hours):
    """Backdate a regular file or directory (Windows has no utime(follow_symlinks=False);
    a symlink is aged with `sweep(now=...)` instead)."""
    old = time.time() - hours * 3600
    os.utime(path, (old, old))


def _workspace(sf, sid):
    with sf() as s:
        return s.get(Scan, sid).workspace_path


def test_expired_workspaces_go_and_leave_a_marker(sf, settings):
    old, old_ws = _finished(sf, settings, "old", hours_ago=25)
    failed, failed_ws = _finished(sf, settings, "failed", hours_ago=30, status="failed")
    fresh, fresh_ws = _finished(sf, settings, "fresh", hours_ago=2)

    result = cleanup.sweep(sf, settings)

    assert result.expired == 2
    assert not old_ws.exists() and not failed_ws.exists() and fresh_ws.exists()
    assert _workspace(sf, old) is None and _workspace(sf, failed) is None
    assert _workspace(sf, fresh) == str(fresh_ws)
    with sf() as s:
        marker = s.scalars(
            select(ScanEvent).where(
                ScanEvent.scan_id == old, ScanEvent.type == cleanup.SWEPT_EVENT_TYPE
            )
        ).one()
    assert marker.message == "The scanned code was cleaned up after 24 hours"


def test_the_retention_setting_is_read_from_the_database(sf, settings):
    write_settings(sf, {"retention_hours": 48})
    sid, ws = _finished(sf, settings, "kept", hours_ago=30)
    assert cleanup.sweep(sf, settings).expired == 0
    assert ws.exists() and _workspace(sf, sid) == str(ws)
    write_settings(sf, {"retention_hours": 1})
    assert cleanup.sweep(sf, settings).expired == 1
    with sf() as s:
        event = s.scalar(select(ScanEvent).where(ScanEvent.scan_id == sid))
    assert event.message == "The scanned code was cleaned up after 1 hour"


def test_a_queued_or_running_ai_job_keeps_its_workspace(sf, settings):
    sid, ws = _finished(sf, settings, "busy", hours_ago=48)
    with sf() as s:
        s.add(AiRun(scan_id=sid, trigger="rerun", status="running", budget_s=600))
        s.commit()
    assert cleanup.sweep(sf, settings).expired == 0
    assert ws.exists()


def test_a_running_scan_is_never_swept(sf, settings):
    sid, ws = _finished(sf, settings, "running", hours_ago=48, status="running")
    assert cleanup.sweep(sf, settings).expired == 0
    assert ws.exists() and _workspace(sf, sid) == str(ws)


def test_a_workspace_outside_the_ws_dir_is_left_alone(sf, settings, tmp_path):
    sid = seed_scan(sf, None)
    outside = tmp_path / "elsewhere" / "ws"
    outside.mkdir(parents=True)
    with sf() as s:
        scan = s.get(Scan, sid)
        scan.workspace_path = str(outside)
        scan.finished_at = utcnow() - timedelta(days=30)
        s.commit()
    assert cleanup.sweep(sf, settings).expired == 0
    assert outside.exists() and _workspace(sf, sid) == str(outside)


def test_old_orphans_go_young_and_referenced_ones_stay(sf, settings):
    old = settings.ws_dir / "0000aaaa"
    young = settings.ws_dir / "0000bbbb"
    for d in (old, young):
        (d / "src").mkdir(parents=True)
    _age(old, 2)
    sid, used = _finished(sf, settings, "used", hours_ago=1)
    _age(used, 5)

    assert cleanup.sweep(sf, settings).orphans == 1
    assert not old.exists() and young.exists() and used.exists()


def test_orphans_wait_while_a_scan_is_still_extracting(sf, settings):
    orphan = settings.ws_dir / "0000cccc"
    orphan.mkdir(parents=True)
    _age(orphan, 3)
    seed_scan(sf, None, status="running")  # no workspace recorded yet
    assert cleanup.sweep(sf, settings).orphans == 0
    assert orphan.exists()


def test_an_orphan_symlink_is_unlinked_not_followed(sf, settings, tmp_path):
    target = tmp_path / "precious"
    target.mkdir()
    (target / "keep.txt").write_text("keep", encoding="utf-8")
    link = settings.ws_dir / "0000dddd"
    settings.ws_dir.mkdir(parents=True, exist_ok=True)
    try:
        link.symlink_to(target, target_is_directory=True)
    except OSError:
        pytest.skip("symlinks are not available here")
    # The link's own mtime is "now": sweep three hours later instead of backdating it.
    assert cleanup.sweep(sf, settings, now=time.time() + 3 * 3600).orphans == 1
    assert not link.is_symlink() and (target / "keep.txt").exists()


def test_the_app_sweeps_in_the_background_and_stops_on_shutdown(settings, monkeypatch):
    import threading

    from fastapi.testclient import TestClient

    from app.main import create_app

    started = threading.Event()
    stops = []

    def slow_sweep(sf, s, *, stop=None):
        started.set()
        stops.append(stop)
        stop.wait(10)  # a long sweep: only the shutdown flag ends it

    monkeypatch.setattr(cleanup, "sweep", slow_sweep)
    on = settings.model_copy(update={"retention_sweep": True})
    with TestClient(create_app(on), base_url="http://127.0.0.1") as client:
        assert client.get("/api/health").status_code == 200  # never waits for the sweep
        assert started.wait(5)
    assert stops[0].is_set()  # the lifespan flagged the running sweep on shutdown


def test_the_sweep_is_off_when_disabled(settings, monkeypatch):
    from fastapi.testclient import TestClient

    from app.main import create_app

    calls = []
    monkeypatch.setattr(cleanup, "sweep", lambda *a, **k: calls.append(1))
    with TestClient(create_app(settings), base_url="http://127.0.0.1"):
        pass
    assert calls == []


async def test_sweep_forever_sweeps_first_and_survives_a_failure(sf, settings, monkeypatch):
    import asyncio
    import threading

    calls = []

    def flaky(sf_, settings_, *, stop=None):
        calls.append(time.monotonic())
        if len(calls) == 1:
            raise RuntimeError("disk")

    monkeypatch.setattr(cleanup, "sweep", flaky)
    stop = threading.Event()
    task = asyncio.create_task(cleanup.sweep_forever(sf, settings, stop, every_s=0.01))
    for _ in range(300):
        if len(calls) >= 2:
            break
        await asyncio.sleep(0.01)
    stop.set()
    await asyncio.wait_for(task, 2)  # ends on its own once stopped
    assert len(calls) >= 2


def test_a_stop_flag_ends_the_sweep_between_entries(sf, settings):
    for name in ("a", "b"):
        _finished(sf, settings, name, hours_ago=48)
    import threading

    stop = threading.Event()
    stop.set()
    assert cleanup.sweep(sf, settings, stop=stop) == cleanup.SweepResult(0, 0, 0)


@pytest.mark.parametrize("stored", ["48", 0, True, 100000, -5, 2.5])
def test_an_odd_retention_value_falls_back_to_the_default(sf, settings, stored):
    from app.db.models import Setting

    with sf() as s:
        s.merge(Setting(key="retention_hours", value_json=__import__("json").dumps(stored)))
        s.commit()
    assert cleanup.retention_hours(sf, settings) == settings.retention_hours


def test_a_cancelled_scan_expires_and_a_null_finish_does_not(sf, settings):
    cancelled, cancelled_ws = _finished(sf, settings, "cancelled", hours_ago=30, status="cancelled")
    nulled, nulled_ws = _finished(sf, settings, "nulled", hours_ago=30)
    with sf() as s:
        s.get(Scan, nulled).finished_at = None
        s.commit()
    assert cleanup.sweep(sf, settings).expired == 1
    assert not cancelled_ws.exists() and _workspace(sf, cancelled) is None
    assert nulled_ws.exists() and _workspace(sf, nulled) == str(nulled_ws)


def test_a_failed_removal_is_recorded_and_retried_as_an_orphan(sf, settings, monkeypatch):
    sid, ws = _finished(sf, settings, "locked", hours_ago=30)

    def locked(path):
        raise OSError("in use")

    monkeypatch.setattr(cleanup, "remove_tree", locked)
    assert cleanup.sweep(sf, settings).expired == 1  # recorded first
    assert ws.exists() and _workspace(sf, sid) is None
    monkeypatch.undo()
    _age(ws, 2)
    assert cleanup.sweep(sf, settings).orphans == 1
    assert not ws.exists()


def test_an_ai_run_queued_after_the_listing_keeps_the_workspace(sf, settings, monkeypatch):
    sid, ws = _finished(sf, settings, "raced", hours_ago=30)
    real_claim = cleanup._claim

    def queue_then_claim(sf_, scan_id, workspace, hours):
        with sf_() as s:
            s.add(AiRun(scan_id=scan_id, trigger="rerun", status="queued", budget_s=600))
            s.commit()
        return real_claim(sf_, scan_id, workspace, hours)

    monkeypatch.setattr(cleanup, "_claim", queue_then_claim)
    assert cleanup.sweep(sf, settings).expired == 0
    assert ws.exists() and _workspace(sf, sid) == str(ws)


def test_only_names_the_code_creates_are_orphans(sf, settings):
    settings.ws_dir.mkdir(parents=True, exist_ok=True)
    not_hex = settings.ws_dir / "my-notes"
    not_hex.mkdir()
    stray = settings.ws_dir / ".DS_Store"
    stray.write_text("x", encoding="utf-8")
    hex_file = settings.ws_dir / "0000eeee"
    hex_file.write_text("x", encoding="utf-8")
    for entry in (not_hex, stray, hex_file):
        _age(entry, 5)
    assert cleanup.sweep(sf, settings).orphans == 0
    assert not_hex.exists() and stray.exists() and hex_file.exists()


def test_orphans_wait_while_a_scan_is_queued(sf, settings):
    orphan = settings.ws_dir / "0000ffff"
    orphan.mkdir(parents=True)
    _age(orphan, 3)
    seed_scan(sf, None, status="queued")
    assert cleanup.sweep(sf, settings).orphans == 0
    assert orphan.exists()


def test_orphaned_upload_files_go_when_old_and_unreferenced(sf, settings):
    from app.db.models import Upload

    settings.uploads_dir.mkdir(parents=True, exist_ok=True)

    def upload_file(name, hours):
        path = settings.uploads_dir / name
        path.write_bytes(b"PK")
        _age(path, hours)
        return path

    orphan = upload_file("0" * 26 + ".upload", 2)
    part = upload_file("1" * 26 + ".part", 2)
    young = upload_file("2" * 26 + ".upload", 0)
    kept = upload_file("3" * 26 + ".upload", 5)
    foreign = upload_file("notes.upload", 5)
    with sf() as s:
        s.add(
            Upload(
                id="3" * 26,
                display_name="k.zip",
                size_bytes=2,
                sha256="0" * 64,
                kind="zip",
                status="accepted",
                stored_path=str(kept),
            )
        )
        s.commit()
    assert cleanup.sweep(sf, settings).orphan_uploads == 2
    assert not orphan.exists() and not part.exists()
    assert young.exists() and kept.exists() and foreign.exists()


def test_a_path_outside_the_ws_dir_is_logged_once(sf, settings, tmp_path, caplog):
    cleanup._warned_outside.clear()
    outside = str(tmp_path / "elsewhere" / "w")
    for _ in range(3):
        cleanup.remove_workspace(settings.ws_dir, "s1", outside)
    warnings = [r for r in caplog.records if "outside" in r.getMessage()]
    assert len(warnings) == 1


def test_remove_tree_unlinks_a_junction_without_descending(tmp_path, monkeypatch):
    from app.intake import workspace

    target = tmp_path / "junction"
    target.mkdir()
    (target / "keep.txt").write_text("keep", encoding="utf-8")
    removed = []
    monkeypatch.setattr(workspace.os.path, "isjunction", lambda p: str(p) == str(target))
    monkeypatch.setattr(workspace.os, "rmdir", lambda p: removed.append(str(p)))
    workspace.remove_tree(target)
    assert removed == [str(target)] and (target / "keep.txt").exists()


def test_rerun_after_the_sweep_is_a_clear_409(client, session_factory, settings):
    sid, _ = _finished(session_factory, settings, "gone", hours_ago=72)
    cleanup.sweep(session_factory, settings)
    r = client.post(f"/api/scans/{sid}/ai-rerun", json={})
    assert r.status_code == 409
    error = r.json()["error"]
    assert error["code"] == "workspace_gone"
    assert error["message"] == "The scanned code was cleaned up after 24 hours"
    assert error["hint"] == "Rescan the project to explain it again"
    assert client.get(f"/api/scans/{sid}").json()["code_available"] is False


def test_a_sweep_racing_a_rerun_is_caught_after_the_insert(
    fake_ollama, client, session_factory, settings, monkeypatch
):
    from app.ai import runs

    sid, ws = _finished(session_factory, settings, "gone", hours_ago=72)
    assert client.get(f"/api/scans/{sid}").json()["code_available"] is True
    real_create = runs.create_run

    def sweep_then_create(sf_, scan_id, **kw):
        cleanup.sweep(sf_, settings)  # wins the race: no AI run exists yet
        return real_create(sf_, scan_id, **kw)

    monkeypatch.setattr(runs, "create_run", sweep_then_create)
    r = client.post(f"/api/scans/{sid}/ai-rerun", json={})
    assert r.status_code == 409 and r.json()["error"]["code"] == "workspace_gone"
    with session_factory() as s:
        run = s.scalars(select(AiRun).where(AiRun.scan_id == sid)).one()
    assert (run.status, run.reason) == ("skipped", "workspace_missing")
    assert not ws.exists()


def test_a_stop_flag_is_checked_before_each_phase(sf, settings, monkeypatch):
    import threading

    stop = threading.Event()
    calls = []

    def expired(sf_, settings_, hours, stop_):
        calls.append("expired")
        stop_.set()  # the app shuts down while the first phase runs
        return 1

    def orphans(*args):
        calls.append("orphans")
        return 0

    def uploads(*args):
        calls.append("uploads")
        return 0

    monkeypatch.setattr(cleanup, "_sweep_expired", expired)
    monkeypatch.setattr(cleanup, "_sweep_orphan_workspaces", orphans)
    monkeypatch.setattr(cleanup, "_sweep_orphan_uploads", uploads)
    assert cleanup.sweep(sf, settings, stop=stop) == cleanup.SweepResult(1, 0, 0)
    assert calls == ["expired"]

    calls.clear()
    assert cleanup.sweep(sf, settings, stop=stop) == cleanup.SweepResult(0, 0, 0)
    assert calls == []  # already stopped: no phase starts


def test_orphan_checks_work_without_the_python_3_13_follow_symlinks_argument(
    sf, settings, tmp_path, monkeypatch
):
    """requires-python is >=3.12: Path.is_dir/is_file(follow_symlinks=...) is 3.13-only."""
    from pathlib import Path

    real_is_dir, real_is_file = Path.is_dir, Path.is_file

    def is_dir(self, *args, **kwargs):
        if args or kwargs:
            raise TypeError("is_dir() takes 1 positional argument")  # Python 3.12
        return real_is_dir(self)

    def is_file(self, *args, **kwargs):
        if args or kwargs:
            raise TypeError("is_file() takes 1 positional argument")
        return real_is_file(self)

    monkeypatch.setattr(Path, "is_dir", is_dir)
    monkeypatch.setattr(Path, "is_file", is_file)

    settings.uploads_dir.mkdir(parents=True, exist_ok=True)
    orphan_dir = settings.ws_dir / "0000eeee"
    (orphan_dir / "src").mkdir(parents=True)
    stray = settings.ws_dir / "0000ffff"  # a file with a workspace name: not ours
    stray.write_text("x", encoding="utf-8")
    upload = settings.uploads_dir / ("4" * 26 + ".upload")
    upload.write_bytes(b"PK")
    odd_dir = settings.uploads_dir / ("5" * 26 + ".part")  # a directory: not ours
    odd_dir.mkdir()
    for path in (orphan_dir, stray, upload, odd_dir):
        _age(path, 3)

    result = cleanup.sweep(sf, settings)
    assert (result.orphans, result.orphan_uploads) == (1, 1)
    assert not orphan_dir.exists() and not upload.exists()
    assert stray.exists() and odd_dir.exists()
