import json

from sqlalchemy import select

from app.api import serializers
from app.db.models import AiCall, AiRun, Finding, FindingAi, Scan
from app.jobs import hooks
from tests.helpers import make_zip
from tests.seed import seed_finding, seed_project, seed_scan
from tests.unit.test_schemas import FINDING_AI, SCAN_AI


def _seeded(session_factory):
    project_id = seed_project(session_factory, "shop")
    scan_id = seed_scan(session_factory, project_id)
    return project_id, scan_id, seed_finding(session_factory, scan_id, fingerprint="fp1")


def test_scan_creation_stores_the_ai_options(client, session_factory, tmp_path):
    archive = make_zip(tmp_path, {"README.md": b"# hi\n"})
    up = client.post(
        "/api/uploads", files={"file": ("p.zip", archive.read_bytes(), "application/zip")}
    )
    body = {
        "upload_id": up.json()["upload_id"],
        "mode": "full",
        "ai": {"triage": True, "review": False},
    }
    scan_id = client.post("/api/scans", json=body).json()["scan_id"]
    with session_factory() as s:
        assert json.loads(s.get(Scan, scan_id).ai_options_json) == {"triage": True, "review": False}


def test_ai_is_null_without_loaders(client, session_factory):
    _, scan_id, finding_id = _seeded(session_factory)
    assert client.get(f"/api/scans/{scan_id}").json()["ai"] is None
    assert client.get(f"/api/findings/{finding_id}").json()["ai"] is None


def test_every_scan_and_finding_response_carries_loaded_ai(client, session_factory):
    project_id, scan_id, finding_id = _seeded(session_factory)
    calls = []

    def findings_loader(s, ids):
        calls.append(("findings", list(ids)))
        return {i: FINDING_AI for i in ids}

    def scans_loader(s, ids):
        calls.append(("scans", list(ids)))
        return {i: SCAN_AI for i in ids}

    serializers.set_ai_loaders(findings=findings_loader, scans=scans_loader)
    assert client.get(f"/api/scans/{scan_id}").json()["ai"] == SCAN_AI
    assert client.get("/api/scans").json()["items"][0]["ai"] == SCAN_AI
    assert client.get(f"/api/projects/{project_id}").json()["scans"][0]["ai"] == SCAN_AI
    assert client.get(f"/api/scans/{scan_id}/findings").json()["items"][0]["ai"] == FINDING_AI
    assert client.get(f"/api/findings/{finding_id}").json()["ai"] == FINDING_AI
    patched = client.patch(f"/api/findings/{finding_id}", json={"status": "confirmed"})
    assert patched.json()["ai"] == FINDING_AI
    assert ("scans", [scan_id]) in calls and ("findings", [finding_id]) in calls


def test_delete_removes_the_ai_rows_and_cancels_the_ai_job(
    client, app, session_factory, monkeypatch
):
    _, scan_id, finding_id = _seeded(session_factory)
    keys = []
    monkeypatch.setattr(app.state.runner, "request_cancel", lambda key: keys.append(key) or False)
    with session_factory() as s:
        run = AiRun(scan_id=scan_id, trigger="rerun", status="done", budget_s=600)
        s.add(run)
        s.flush()
        s.add(
            FindingAi(
                finding_id=finding_id,
                scan_id=scan_id,
                run_id=run.id,
                grounding="grounded",
                model="qwen2.5-coder:1.5b",
                model_digest="sha256:ab",
            )
        )
        s.add(
            AiCall(
                run_id=run.id,
                scan_id=scan_id,
                kind="triage",
                prompt_text="p",
                response_text="r",
                outcome="ok",
            )
        )
        s.commit()
    assert client.delete(f"/api/scans/{scan_id}").status_code == 204
    with session_factory() as s:
        for model in (AiCall, FindingAi, AiRun, Finding):
            assert s.scalars(select(model)).all() == []
    assert keys == [scan_id, hooks.ai_job_key(scan_id)]


def test_a_queued_scan_says_what_it_waits_for(client, app, session_factory, monkeypatch):
    project_id = seed_project(session_factory, "shop")
    busy_id = seed_scan(session_factory, project_id, display_name="shop.zip")
    queued_id = seed_scan(session_factory, project_id, status="queued")
    monkeypatch.setattr(app.state.runner, "busy", lambda: ("ai_run", hooks.ai_job_key(busy_id)))
    assert client.get(f"/api/scans/{queued_id}").json()["waiting_for"] == {
        "kind": "ai_run",
        "scan_id": busy_id,
        "display_name": "shop.zip",
    }
    assert client.get(f"/api/scans/{busy_id}").json()["waiting_for"] is None  # not queued
    monkeypatch.setattr(app.state.runner, "busy", lambda: ("ai_calibrate", "ai:calibrate"))
    assert client.get(f"/api/scans/{queued_id}").json()["waiting_for"] == {
        "kind": "ai_calibrate",
        "scan_id": None,
        "display_name": None,
    }
    monkeypatch.setattr(app.state.runner, "busy", lambda: None)
    assert client.get(f"/api/scans/{queued_id}").json()["waiting_for"] is None


def test_diagnostics_reports_hook_outcomes(client, session_factory):
    _, scan_id, _ = _seeded(session_factory)
    hooks_diag = {"ai": {"status": "failed", "duration_s": 0.5, "error": "RuntimeError: x"}}
    with session_factory() as s:
        s.get(Scan, scan_id).diagnostics_json = json.dumps({"hooks": hooks_diag})
        s.commit()
    assert client.get(f"/api/scans/{scan_id}/diagnostics").json()["hooks"] == hooks_diag
