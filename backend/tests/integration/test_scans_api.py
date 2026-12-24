import json
import time

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from app.api.schemas import REAL_CATEGORY_IDS
from app.db.models import Finding, Scan, ScanEvent, ScanFile, Upload
from app.ids import new_id
from app.jobs import runner as runner_module
from app.jobs.cancel import CancelToken
from app.main import create_app
from tests.helpers import stamp_schema_version


def _upload(sf, *, status="accepted", stored_path="/tmp/x.zip", reason=None) -> str:
    uid = new_id()
    with sf() as s:
        s.add(
            Upload(
                id=uid,
                display_name="app.zip",
                size_bytes=10,
                sha256="0" * 64,
                kind="zip",
                status=status,
                reject_reason=reason,
                entry_count=1,
                declared_bytes=1,
                skipped_json="[]",
                stored_path=stored_path,
            )
        )
        s.commit()
    return uid


def _scan(
    sf,
    upload_id,
    *,
    status="done",
    phase="done",
    progress=100,
    summary=None,
    workspace=None,
    mode="full",
    events=0,
) -> str:
    sid = new_id()
    with sf() as s:
        s.add(
            Scan(
                id=sid,
                upload_id=upload_id,
                mode=mode,
                categories_json="[]",
                status=status,
                phase=phase,
                progress_pct=progress,
                workspace_path=workspace,
                summary_json=json.dumps(summary) if summary else "{}",
            )
        )
        for i in range(events):
            s.add(
                ScanEvent(
                    scan_id=sid, phase="bandit", level="info", message=f"e{i}", progress_pct=i
                )
            )
        s.commit()
    return sid


def _finding(sf, sid, **kw) -> int:
    base = dict(
        scan_id=sid,
        fingerprint=new_id() + new_id()[:14],
        category="injection",
        title="SQL built with f-string",
        severity="high",
        severity_static="high",
        confidence="high",
        cwe="CWE-89",
        owasp="A03:2021",
        file="db.py",
        line_start=3,
        line_end=3,
        snippet="cur.execute(q)",
        context_json='["a"]',
        evidence_json='{"tool":"bandit"}',
        remediation="fix",
        source_tool="bandit",
        rule_id="B608",
        status="open",
    )
    base.update(kw)
    with sf() as s:
        f = Finding(**base)
        s.add(f)
        s.commit()
        return f.id


def test_create_scan_enqueues_and_worker_runs_it(settings, monkeypatch, tmp_path):
    seen = []

    def fake_run_scan(scan_id, session_factory, settings_, cancel):
        seen.append(scan_id)
        with session_factory() as s:
            scan = s.get(Scan, scan_id)
            scan.status, scan.phase, scan.progress_pct = "done", "done", 100
            scan.summary_json = json.dumps(
                {"total": 0, "grade": "A", "coverage": {"injection": "ran"}}
            )
            s.commit()

    monkeypatch.setattr(runner_module, "run_scan", fake_run_scan)
    with TestClient(
        create_app(settings), base_url="http://127.0.0.1", headers={"X-VibeScan": "1"}
    ) as c:
        sf = c.app.state.session_factory
        uid = _upload(sf)
        r = c.post("/api/scans", json={"upload_id": uid, "mode": "full", "categories": ["ignored"]})
        assert r.status_code == 202, r.text
        sid = r.json()["scan_id"]
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            body = c.get(f"/api/scans/{sid}").json()
            if body["status"] == "done":
                break
            time.sleep(0.05)
        assert body["status"] == "done" and body["categories"] == list(REAL_CATEGORY_IDS)
        assert body["summary"]["grade"] == "A" and body["coverage"] == {"injection": "ran"}
        assert body["display_name"] == "app.zip" and body["mode"] == "full"
    assert seen == [sid]


def test_create_scan_errors(client, session_factory):
    sf = session_factory
    r = client.post("/api/scans", json={"upload_id": "nope", "mode": "full"})
    assert r.status_code == 404 and r.json()["error"]["code"] == "not_found"
    rejected = _upload(sf, status="rejected", reason="encrypted")
    r = client.post("/api/scans", json={"upload_id": rejected, "mode": "full"})
    assert r.status_code == 409 and "encrypted" in r.json()["error"]["message"]
    consumed = _upload(sf, stored_path=None)
    r = client.post("/api/scans", json={"upload_id": consumed, "mode": "full"})
    assert r.status_code == 409 and "again" in r.json()["error"]["hint"].lower()
    ok = _upload(sf)
    r = client.post("/api/scans", json={"upload_id": ok, "mode": "targeted"})
    assert r.status_code == 422 and r.json()["error"]["code"] == "validation_error"
    r = client.post(
        "/api/scans", json={"upload_id": ok, "mode": "targeted", "categories": ["bogus"]}
    )
    assert r.status_code == 422
    r = client.post("/api/scans", content=b"{}", headers={"Content-Type": "text/plain"})
    assert r.status_code == 415


def test_list_and_detail_shapes(client, session_factory):
    sf = session_factory
    uid = _upload(sf)
    older = _scan(sf, uid, events=60)
    time.sleep(0.01)
    newer = _scan(sf, uid, status="queued", phase="queued", progress=0)
    items = client.get("/api/scans").json()["items"]
    assert [i["id"] for i in items][:2] == [newer, older]
    assert all(i["events"] == [] for i in items)
    assert items[1]["summary"] is None and items[1]["coverage"] is None
    detail = client.get(f"/api/scans/{older}").json()
    assert set(detail) == {
        "project_id",
        "project_name",
        "id",
        "upload_id",
        "display_name",
        "mode",
        "categories",
        "status",
        "phase",
        "progress_pct",
        "created_at",
        "started_at",
        "finished_at",
        "error",
        "summary",
        "coverage",
        "events",
        "ai",
        "waiting_for",
        "code_available",
        "kind",
        "target",
        "network",
        "email",
        "routes",
    }
    assert (detail["kind"], detail["target"], detail["network"], detail["email"]) == (
        "code",
        None,
        None,
        None,
    )
    assert len(detail["events"]) == 50
    assert [e["message"] for e in detail["events"]][:2] == [
        "e10",
        "e11",
    ]  # oldest of the last 50 first
    assert set(detail["events"][0]) == {
        "ts",
        "phase",
        "level",
        "message",
        "progress_pct",
        "type",
        "finding_id",
        "title",
        "severity",
        "file",
        "line",
    }
    assert client.get("/api/scans/unknown").status_code == 404


def _live_token(app, key):
    """Stand in for a queued/running job of `key`: token_for() no longer registers one."""
    token = CancelToken()
    app.state.runner._live.setdefault(key, []).append(token)
    return token


def test_cancel_running_queued_and_finished(client, app, session_factory):
    sf = session_factory
    uid = _upload(sf)
    running = _scan(sf, uid, status="running", phase="bandit", progress=40)
    token = _live_token(app, running)
    r = client.post(f"/api/scans/{running}/cancel")
    assert r.status_code == 202 and r.json() == {"status": "cancelling"}
    assert token.is_set()
    with sf() as s:
        assert s.get(Scan, running).status == "running"  # the worker flips it to cancelled
    orphan = _scan(sf, uid, status="queued", phase="queued", progress=0)  # unknown to the runner
    r = client.post(f"/api/scans/{orphan}/cancel")
    assert r.status_code == 202
    with sf() as s:
        row = s.get(Scan, orphan)
        assert row.status == "cancelled" and row.finished_at is not None
    done = _scan(sf, uid)
    r = client.post(f"/api/scans/{done}/cancel")
    assert r.status_code == 409 and r.json()["error"]["code"] == "conflict"
    assert client.post("/api/scans/unknown/cancel").status_code == 404


def test_cancel_then_cancel_again_is_409(client, app, session_factory):
    sf = session_factory
    running = _scan(sf, _upload(sf), status="running", phase="bandit", progress=40)
    _live_token(app, running)
    assert client.post(f"/api/scans/{running}/cancel").status_code == 202
    r = client.post(f"/api/scans/{running}/cancel")
    assert r.status_code == 409 and "already" in r.json()["error"]["message"].lower()


def test_delete_removes_rows_and_workspace(client, session_factory, settings):
    sf = session_factory
    ws = settings.ws_dir / "abcd1234"
    (ws / "src").mkdir(parents=True)
    (ws / "src" / "a.py").write_text("x = 1\n", encoding="utf-8")
    sid = _scan(sf, _upload(sf), workspace=str(ws), events=3)
    _finding(sf, sid)
    with sf() as s:
        s.add(
            ScanFile(
                scan_id=sid,
                rel_path="a.py",
                language="python",
                framework_hints="[]",
                size_bytes=6,
                line_count=1,
                skipped_reason=None,
            )
        )
        s.commit()
    r = client.delete(f"/api/scans/{sid}")
    assert r.status_code == 204 and r.content == b""
    assert not ws.exists()
    with sf() as s:
        assert s.get(Scan, sid) is None
        for model in (Finding, ScanEvent, ScanFile):
            assert s.scalars(select(model).where(model.scan_id == sid)).all() == []
    assert client.get(f"/api/scans/{sid}").status_code == 404
    assert client.delete(f"/api/scans/{sid}").status_code == 404
    running = _scan(sf, _upload(sf), status="running", phase="bandit", progress=10)
    assert client.delete(f"/api/scans/{running}").status_code == 409


def test_delete_without_workspace_is_fine(client, session_factory):
    sid = _scan(session_factory, _upload(session_factory), workspace=None)
    assert client.delete(f"/api/scans/{sid}").status_code == 204


def test_findings_filters_sort_and_pagination(client, session_factory):
    sf = session_factory
    sid = _scan(sf, _upload(sf))
    _finding(
        sf, sid, severity="low", file="z.py", title="low one", rule_id="B311", category="session"
    )
    _finding(sf, sid, severity="critical", file="m.py", title="crit", status="confirmed")
    _finding(sf, sid, severity="high", file="a.py", line_start=9, title="high a9")
    _finding(
        sf,
        sid,
        severity="high",
        file="a.py",
        line_start=2,
        title="high a2",
        source_tool="analyzer",
        rule_id="vibescan.meta.scanner_config",
        category="meta",
    )
    _finding(sf, sid, severity="info", file=None, title="info none", snippet="yaml.load(x)")
    page = client.get(f"/api/scans/{sid}/findings").json()
    assert page["total"] == 5
    assert [f["title"] for f in page["items"]] == [
        "crit",
        "high a2",
        "high a9",
        "low one",
        "info none",
    ]
    item = page["items"][0]
    assert set(item) == {
        "id",
        "scan_id",
        "category",
        "title",
        "severity",
        "severity_static",
        "severity_ai",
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
        "ai_verdict",
        "grounded",
        "status",
        "note",
        "status_changed_at",
        "resolved_at",
        "ai",
    }
    assert item["context"] == ["a"] and item["evidence"] == {"tool": "bandit"}
    assert client.get(f"/api/scans/{sid}/findings?severity=high").json()["total"] == 2
    assert client.get(f"/api/scans/{sid}/findings?category=session").json()["total"] == 1
    assert client.get(f"/api/scans/{sid}/findings?source=analyzer").json()["total"] == 1
    assert client.get(f"/api/scans/{sid}/findings?status=confirmed").json()["total"] == 1
    assert client.get(f"/api/scans/{sid}/findings?rule=B311").json()["total"] == 1
    assert client.get(f"/api/scans/{sid}/findings?q=yaml").json()["total"] == 1  # matches snippet
    assert (
        client.get(f"/api/scans/{sid}/findings?q=A.PY").json()["total"] == 2
    )  # file, case-insensitive
    paged = client.get(f"/api/scans/{sid}/findings?offset=1&limit=2").json()
    assert paged["total"] == 5 and [f["title"] for f in paged["items"]] == ["high a2", "high a9"]
    by_file = client.get(f"/api/scans/{sid}/findings?sort=file").json()["items"]
    assert [f["file"] for f in by_file] == ["a.py", "a.py", "m.py", "z.py", None]
    by_cat = client.get(f"/api/scans/{sid}/findings?sort=category").json()["items"]
    assert [f["category"] for f in by_cat][:3] == ["injection", "injection", "injection"]
    assert client.get(f"/api/scans/{sid}/findings?sort=bogus").status_code == 422
    assert client.get(f"/api/scans/{sid}/findings?limit=0").status_code == 422
    assert client.get("/api/scans/unknown/findings").status_code == 404


def test_diagnostics_shape(client, session_factory):
    sf = session_factory
    summary = {
        "total": 1,
        "scanner": {
            "bandit": {
                "returncode": 0,
                "duration_s": 1.5,
                "timed_out": False,
                "killed_for_memory": False,
                "errors": ["x.py: boom"],
            }
        },
    }
    sid = _scan(sf, _upload(sf), summary=summary, events=2)
    with sf() as s:
        s.add(
            ScanFile(
                scan_id=sid,
                rel_path="a.py",
                language="python",
                framework_hints='["flask"]',
                size_bytes=6,
                line_count=1,
                skipped_reason=None,
            )
        )
        s.add(
            ScanFile(
                scan_id=sid,
                rel_path="big.bin",
                language=None,
                framework_hints="[]",
                size_bytes=5_000_000,
                line_count=0,
                skipped_reason="binary",
            )
        )
        s.commit()
    d = client.get(f"/api/scans/{sid}/diagnostics").json()
    assert {"files", "events", "scanner", "hooks"} <= set(d) and isinstance(d["hooks"], dict)
    assert [f["rel_path"] for f in d["files"]] == ["a.py", "big.bin"]
    assert d["files"][1]["skipped_reason"] == "binary"
    assert len(d["events"]) == 2
    assert d["scanner"]["bandit"]["errors"] == ["x.py: boom"]
    bare = _scan(sf, _upload(sf))
    d = client.get(f"/api/scans/{bare}/diagnostics").json()
    assert set(d["scanner"]) == {"bandit", "semgrep"}
    for tool in ("bandit", "semgrep"):
        assert d["scanner"][tool]["returncode"] is None
        assert d["scanner"][tool]["errors"] == []
    assert client.get("/api/scans/unknown/diagnostics").status_code == 404


def test_scans_endpoints_return_503_on_schema_mismatch(settings):
    stamp_schema_version(settings.db_path, 99)
    with TestClient(
        create_app(settings), base_url="http://127.0.0.1", headers={"X-VibeScan": "1"}
    ) as c:
        r = c.get("/api/scans")
        assert r.status_code == 503 and r.json()["error"]["code"] == "schema_mismatch"
        r = c.post("/api/scans", json={"upload_id": "x", "mode": "full"})
        assert r.status_code == 503


@pytest.mark.parametrize("path", ["/api/scans", "/api/scans/abc", "/api/scans/abc/findings"])
def test_routes_are_registered_before_the_api_fallback(client, path):
    r = client.get(path)
    assert r.status_code in (200, 404)
    if r.status_code == 404:
        assert "No API route" not in r.json()["error"]["message"]


def test_delete_survives_a_workspace_cleanup_failure(
    client, session_factory, monkeypatch, settings
):
    from app.jobs import cleanup

    def boom(path):
        raise OSError("locked")

    monkeypatch.setattr(cleanup, "remove_tree", boom)
    sid = _scan(session_factory, _upload(session_factory), workspace=str(settings.ws_dir / "w1"))
    assert client.delete(f"/api/scans/{sid}").status_code == 204
    with session_factory() as s:
        assert s.get(Scan, sid) is None


def test_scan_detail_serialises_a_withheld_grade_as_null(client, session_factory):
    summary = {
        "risk": 0.0,
        "grade": None,
        "incomplete": True,
        "total": 0,
        "coverage": {"injection": "skipped"},
    }
    sid = _scan(session_factory, _upload(session_factory), summary=summary)
    body = client.get(f"/api/scans/{sid}").json()
    assert body["summary"]["grade"] is None and body["summary"]["incomplete"] is True
    assert body["coverage"] == {"injection": "skipped"}
    assert client.get("/api/scans").json()["items"][0]["summary"]["grade"] is None


@pytest.mark.parametrize(
    "query",
    [
        "offset=1e23",
        "offset=99999999999999999999999",
        "offset=9223372036854775808",
        "limit=1e23",
        "limit=501",
    ],
)
def test_findings_paging_params_out_of_range_are_422(client, session_factory, query):
    sid = _scan(session_factory, _upload(session_factory))
    r = client.get(f"/api/scans/{sid}/findings?{query}")
    assert r.status_code == 422, r.text
    assert r.json()["error"]["code"] == "validation_error"


def test_findings_offset_at_the_int64_maximum_is_an_empty_page(client, session_factory):
    sid = _scan(session_factory, _upload(session_factory))
    r = client.get(f"/api/scans/{sid}/findings?offset={2**63 - 1}")
    assert r.status_code == 200 and r.json() == {"total": 0, "items": []}


class _FlipsToRunning:
    """Records cancel requests: a delete that did not happen must not cancel anything."""

    def __init__(self, sf, scan_id):
        self.sf, self.scan_id, self.cancelled = sf, scan_id, []

    def request_cancel(self, scan_id):
        self.cancelled.append(scan_id)
        return True


def test_delete_is_conditional_on_status_at_delete_time(client, session_factory, monkeypatch):
    from app.api import scans as scans_module

    sf = session_factory
    sid = _scan(sf, _upload(sf), status="queued", phase="queued", progress=0)
    _finding(sf, sid)
    runner = _FlipsToRunning(sf, sid)
    # The worker starts the scan between the status read and the DELETE statements.
    original_delete = scans_module.delete

    def delete_after_flip(model):
        with sf() as s:
            s.get(Scan, sid).status = "running"
            s.commit()
        monkeypatch.setattr(scans_module, "delete", original_delete)
        return original_delete(model)

    monkeypatch.setattr(scans_module, "delete", delete_after_flip)
    client.app.state.runner, previous = runner, client.app.state.runner
    try:
        r = client.delete(f"/api/scans/{sid}")
    finally:
        client.app.state.runner = previous
    assert r.status_code == 409 and r.json()["error"]["code"] == "conflict"
    assert runner.cancelled == []  # a failed delete must not cancel the scan it did not delete
    with sf() as s:
        assert s.get(Scan, sid).status == "running"
        assert s.scalar(select(Finding).where(Finding.scan_id == sid)) is not None


def test_delete_of_a_scan_that_vanished_meanwhile_is_404(client, session_factory, monkeypatch):
    from app.api import scans as scans_module

    sf = session_factory
    sid = _scan(sf, _upload(sf))
    original_delete = scans_module.delete

    def delete_after_other_delete(model):
        with sf() as s:
            s.execute(original_delete(Scan).where(Scan.id == sid))
            s.commit()
        monkeypatch.setattr(scans_module, "delete", original_delete)
        return original_delete(model)

    monkeypatch.setattr(scans_module, "delete", delete_after_other_delete)
    assert client.delete(f"/api/scans/{sid}").status_code == 404


def test_create_scan_twice_for_one_upload_is_409_while_one_is_active(client, session_factory):
    sf = session_factory
    uid = _upload(sf)
    queued = _scan(sf, uid, status="queued", phase="queued", progress=0)
    r = client.post("/api/scans", json={"upload_id": uid, "mode": "full"})
    assert r.status_code == 409 and r.json()["error"]["code"] == "conflict"
    assert "already" in r.json()["error"]["message"]
    running_upload = _upload(sf)
    _scan(sf, running_upload, status="running", phase="bandit", progress=40)
    r = client.post("/api/scans", json={"upload_id": running_upload, "mode": "full"})
    assert r.status_code == 409
    with sf() as s:  # nothing was created by the refused requests
        assert len(s.scalars(select(Scan).where(Scan.upload_id == uid)).all()) == 1
    with sf() as s:
        s.get(Scan, queued).status = "failed"
        s.commit()
    assert client.post("/api/scans", json={"upload_id": uid, "mode": "full"}).status_code == 202


def test_cancel_of_a_queued_scan_known_to_the_worker_is_recorded_at_once(
    client, app, session_factory
):
    sf = session_factory
    queued = _scan(sf, _upload(sf), status="queued", phase="queued", progress=0)
    token = _live_token(app, queued)  # the worker has it queued
    assert client.post(f"/api/scans/{queued}/cancel").status_code == 202
    assert token.is_set()
    with sf() as s:
        row = s.get(Scan, queued)
        assert row.status == "cancelled" and row.finished_at is not None
        events = s.scalars(select(ScanEvent).where(ScanEvent.scan_id == queued)).all()
    assert [e.message for e in events] == ["Cancelled by user"]
    assert client.get(f"/api/scans/{queued}").json()["status"] == "cancelled"
    assert client.post(f"/api/scans/{queued}/cancel").status_code == 409
