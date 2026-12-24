"""R48: DELETE /api/projects/{id} and POST /api/scans/delete (bulk)."""

from pathlib import Path

from sqlalchemy import select

from app.db.models import AiRun, Finding, Project, ProjectAlias, Scan, ScanEvent
from app.jobs import hooks
from app.jobs.cancel import CancelToken
from tests.seed import seed_finding, seed_project, seed_scan


def _live_token(app, key):
    token = CancelToken()
    app.state.runner._live.setdefault(key, []).append(token)
    return token


def _with_workspace(sf, scan_id, path):
    (path / "src").mkdir(parents=True)
    (path / "src" / "a.py").write_text("x = 1\n", encoding="utf-8")
    with sf() as s:
        s.get(Scan, scan_id).workspace_path = str(path)
        s.commit()


def _with_ai_and_events(sf, scan_id):
    with sf() as s:
        s.add(AiRun(scan_id=scan_id, trigger="rerun", status="done", budget_s=600))
        s.add(ScanEvent(scan_id=scan_id, phase="bandit", level="info", message="e"))
        s.commit()


def _rows(sf, model, scan_id):
    with sf() as s:
        return s.scalars(select(model).where(model.scan_id == scan_id)).all()


# --- DELETE /api/projects/{id} ----------------------------------------------------------------


def test_delete_project_removes_it_its_scans_rows_aliases_and_workspaces(
    client, session_factory, settings
):
    sf = session_factory
    pid = seed_project(sf, "shop")
    done = seed_scan(sf, pid, display_name="shop.zip")
    seed_finding(sf, done, fingerprint="fp1")
    _with_ai_and_events(sf, done)
    _with_workspace(sf, done, settings.ws_dir / "one")
    failed = seed_scan(sf, pid, status="failed")
    other_project = seed_project(sf, "other")
    kept = seed_scan(sf, other_project)
    with sf() as s:
        s.add(ProjectAlias(alias_name="old-shop", project_id=pid))
        s.commit()

    r = client.delete(f"/api/projects/{pid}")
    assert r.status_code == 204 and r.content == b""

    assert not (settings.ws_dir / "one").exists()
    with sf() as s:
        assert s.get(Project, pid) is None
        assert s.get(Scan, done) is None and s.get(Scan, failed) is None
        assert s.scalars(select(ProjectAlias).where(ProjectAlias.project_id == pid)).all() == []
        assert s.get(Scan, kept) is not None and s.get(Project, other_project) is not None
    for model in (Finding, ScanEvent, AiRun):
        assert _rows(sf, model, done) == []
    assert client.get(f"/api/projects/{pid}").status_code == 404
    assert [p["id"] for p in client.get("/api/projects").json()["items"]] == [other_project]


def test_delete_project_cancels_running_and_queued_scans_and_their_ai_jobs(
    client, app, session_factory
):
    sf = session_factory
    pid = seed_project(sf, "busy")
    running = seed_scan(sf, pid, status="running")
    queued = seed_scan(sf, pid, status="queued")
    seed_finding(sf, running, fingerprint="partial")
    tokens = {
        key: _live_token(app, key)
        for key in (running, queued, hooks.ai_job_key(running), hooks.ai_job_key(queued))
    }

    assert client.delete(f"/api/projects/{pid}").status_code == 204

    assert all(token.is_set() for token in tokens.values())
    with sf() as s:
        assert s.get(Scan, running) is None and s.get(Scan, queued) is None
        assert s.get(Project, pid) is None
    assert _rows(sf, Finding, running) == []


def test_delete_project_cancels_only_after_the_commit(client, app, session_factory, monkeypatch):
    sf = session_factory
    pid = seed_project(sf, "order")
    running = seed_scan(sf, pid, status="running")
    seen = []

    def request_cancel(key):
        with sf() as s:
            seen.append((key, s.get(Scan, running) is not None))
        return True

    monkeypatch.setattr(app.state.runner, "request_cancel", request_cancel)
    assert client.delete(f"/api/projects/{pid}").status_code == 204
    # R49: rows first, then the flags (a running scan stops quietly once its row is gone).
    assert seen == [(running, False), (hooks.ai_job_key(running), False)]


def test_delete_unknown_project_is_a_404_envelope(client):
    r = client.delete("/api/projects/nope")
    assert r.status_code == 404
    body = r.json()["error"]
    assert body["code"] == "not_found" and "nope" in body["message"] and body["hint"]


def test_delete_project_needs_the_vibescan_header(client, session_factory):
    pid = seed_project(session_factory, "guarded")
    r = client.delete(f"/api/projects/{pid}", headers={"X-VibeScan": "0"})
    assert r.status_code == 403
    with session_factory() as s:
        assert s.get(Project, pid) is not None


def test_delete_project_survives_a_workspace_cleanup_failure(
    client, session_factory, monkeypatch, settings
):
    from app.jobs import cleanup

    def boom(path):
        raise OSError("locked")

    monkeypatch.setattr(cleanup, "remove_tree", boom)
    pid = seed_project(session_factory, "locked")
    sid = seed_scan(session_factory, pid)
    _with_workspace(session_factory, sid, settings.ws_dir / "locked")
    assert client.delete(f"/api/projects/{pid}").status_code == 204
    with session_factory() as s:
        assert s.get(Scan, sid) is None and s.get(Project, pid) is None


# --- POST /api/scans/delete ---------------------------------------------------------------------


def test_bulk_delete_removes_the_listed_scans_and_reports_unknown_ids(
    client, session_factory, settings
):
    sf = session_factory
    pid = seed_project(sf, "bulk")
    a = seed_scan(sf, pid)
    b = seed_scan(sf, pid, status="failed")
    keep = seed_scan(sf, pid)
    seed_finding(sf, a, fingerprint="fa")
    _with_ai_and_events(sf, b)
    _with_workspace(sf, a, settings.ws_dir / "a")

    r = client.post("/api/scans/delete", json={"ids": [a, "missing", b, a]})
    assert r.status_code == 200
    assert r.json() == {"deleted": 2, "not_found": ["missing"]}

    assert not (settings.ws_dir / "a").exists()
    with sf() as s:
        assert s.get(Scan, a) is None and s.get(Scan, b) is None
        assert s.get(Scan, keep) is not None
        assert s.get(Project, pid) is not None  # the project stays, even when emptied
    for model in (Finding, ScanEvent, AiRun):
        assert _rows(sf, model, a) == [] and _rows(sf, model, b) == []


def test_bulk_delete_cancels_running_scans_and_ai_jobs_first(client, app, session_factory):
    sf = session_factory
    running = seed_scan(sf, None, status="running")
    done = seed_scan(sf, None)
    scan_token = _live_token(app, running)
    ai_token = _live_token(app, hooks.ai_job_key(done))

    r = client.post("/api/scans/delete", json={"ids": [running, done]})
    assert r.status_code == 200 and r.json() == {"deleted": 2, "not_found": []}
    assert scan_token.is_set() and ai_token.is_set()
    with sf() as s:
        assert s.get(Scan, running) is None and s.get(Scan, done) is None


def test_bulk_delete_of_an_empty_list_deletes_nothing(client, session_factory):
    sid = seed_scan(session_factory, None)
    r = client.post("/api/scans/delete", json={"ids": []})
    assert r.status_code == 200 and r.json() == {"deleted": 0, "not_found": []}
    with session_factory() as s:
        assert s.get(Scan, sid) is not None


def test_bulk_delete_accepts_500_ids_and_rejects_501(client):
    ok = client.post("/api/scans/delete", json={"ids": [f"id{i}" for i in range(500)]})
    assert ok.status_code == 200 and len(ok.json()["not_found"]) == 500
    r = client.post("/api/scans/delete", json={"ids": [f"id{i}" for i in range(501)]})
    assert r.status_code == 422 and r.json()["error"]["code"] == "validation_error"


def test_bulk_delete_validates_its_body(client):
    for body in ({}, {"ids": "abc"}, {"ids": [1]}, {"ids": [""]}, {"ids": [], "extra": 1}):
        r = client.post("/api/scans/delete", json=body)
        assert r.status_code == 422, body


def test_bulk_delete_needs_the_vibescan_header(client, session_factory):
    sid = seed_scan(session_factory, None)
    r = client.post("/api/scans/delete", json={"ids": [sid]}, headers={"X-VibeScan": "0"})
    assert r.status_code == 403
    with session_factory() as s:
        assert s.get(Scan, sid) is not None


# --- disk clean-up: path guard and uploads -------------------------------------------------------


def _upload_file(sf, settings, *, name="u.zip", inside=True, tmp_path=None) -> tuple[str, Path]:
    from app.db.models import Upload
    from app.ids import new_id

    folder = settings.uploads_dir if inside else tmp_path
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / name
    path.write_bytes(b"PK")
    uid = new_id()
    with sf() as s:
        s.add(
            Upload(
                id=uid,
                display_name=name,
                size_bytes=2,
                sha256="0" * 64,
                kind="zip",
                status="accepted",
                stored_path=str(path),
            )
        )
        s.commit()
    return uid, path


def _scan_of(sf, upload_id, status="queued") -> str:
    sid = seed_scan(sf, None, status=status)
    with sf() as s:
        s.get(Scan, sid).upload_id = upload_id
        s.commit()
    return sid


def test_bulk_delete_removes_the_unused_upload_and_its_file(client, session_factory, settings):
    from app.db.models import Upload

    sf = session_factory
    uid, path = _upload_file(sf, settings)
    queued = _scan_of(sf, uid)
    shared_uid, shared_path = _upload_file(sf, settings, name="shared.zip")
    gone = _scan_of(sf, shared_uid, status="done")
    stays = _scan_of(sf, shared_uid, status="done")

    r = client.post("/api/scans/delete", json={"ids": [queued, gone]})
    assert r.json() == {"deleted": 2, "not_found": []}
    assert not path.exists()
    assert shared_path.exists()  # still used by `stays`
    with sf() as s:
        assert s.get(Upload, uid) is None
        assert s.get(Upload, shared_uid) is not None and s.get(Scan, stays) is not None


def test_single_delete_removes_the_unused_upload_and_its_file(client, session_factory, settings):
    from app.db.models import Upload

    sf = session_factory
    uid, path = _upload_file(sf, settings)
    sid = _scan_of(sf, uid, status="done")
    assert client.delete(f"/api/scans/{sid}").status_code == 204
    assert not path.exists()
    with sf() as s:
        assert s.get(Upload, uid) is None


def test_an_upload_file_outside_the_uploads_dir_is_never_touched(
    client, session_factory, settings, tmp_path
):
    from app.db.models import Upload

    sf = session_factory
    uid, path = _upload_file(sf, settings, inside=False, tmp_path=tmp_path / "elsewhere")
    sid = _scan_of(sf, uid, status="done")
    assert client.post("/api/scans/delete", json={"ids": [sid]}).status_code == 200
    assert path.exists()
    with sf() as s:
        assert s.get(Upload, uid) is None


def test_a_workspace_outside_the_ws_dir_is_never_touched(
    client, session_factory, settings, tmp_path
):
    sf = session_factory
    single = seed_scan(sf, None)
    bulk = seed_scan(sf, None)
    project = seed_project(sf, "outside")
    in_project = seed_scan(sf, project)
    paths = {}
    for sid, name in ((single, "one"), (bulk, "two"), (in_project, "three")):
        paths[sid] = tmp_path / "elsewhere" / name
        _with_workspace(sf, sid, paths[sid])
    nested = seed_scan(sf, None)  # under ws_dir, but not directly
    paths[nested] = settings.ws_dir / "deep" / "ws"
    _with_workspace(sf, nested, paths[nested])

    assert client.delete(f"/api/scans/{single}").status_code == 204
    assert client.post("/api/scans/delete", json={"ids": [bulk, nested]}).status_code == 200
    assert client.delete(f"/api/projects/{project}").status_code == 204
    assert all(p.exists() for p in paths.values())
    with sf() as s:
        assert all(s.get(Scan, sid) is None for sid in paths)


def test_delete_project_conflicts_cleanly_when_a_scan_joins_meanwhile(
    client, session_factory, monkeypatch
):
    from app.api import projects as projects_module
    from app.ids import new_id

    sf = session_factory
    pid = seed_project(sf, "racy")
    first = seed_scan(sf, pid)
    real_purge = projects_module.purge_scans

    def purge_then_join(s, ids):
        rows = real_purge(s, ids)
        s.add(Scan(id=new_id(), mode="full", status="queued", phase="queued", project_id=pid))
        s.flush()
        return rows

    monkeypatch.setattr(projects_module, "purge_scans", purge_then_join)
    r = client.delete(f"/api/projects/{pid}")
    assert r.status_code == 409
    assert r.json()["error"]["code"] == "conflict" and r.json()["error"]["hint"]
    with sf() as s:
        assert s.get(Project, pid) is not None and s.get(Scan, first) is not None
