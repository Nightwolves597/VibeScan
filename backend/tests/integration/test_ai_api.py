import pytest

from app.ai import calibrate, models, runs
from app.ai.models import GIB
from app.db.models import AiRun
from tests.ai_helpers import add_finding, add_scan, wait_until


@pytest.fixture(autouse=True)
def plenty_of_ram(monkeypatch):
    monkeypatch.setattr(models, "available_ram", lambda: 64 * GIB)
    monkeypatch.setattr(models, "total_ram", lambda: 32 * GIB)


@pytest.fixture(autouse=True)
def no_calibration_error(monkeypatch):
    """`calibrate.last_error` lives for the process: earlier tests must not leak a failure."""
    monkeypatch.setattr(calibrate, "last_error", None)


def _err(r):
    return r.status_code, r.json()["error"]["code"]


def test_rerun_matrix(fake_ollama, client, session_factory):
    sf = session_factory
    add_scan(sf, "d1")
    add_scan(sf, "run1", status="running")
    add_scan(sf, "net1", mode="network")
    assert _err(client.post("/api/scans/nope/ai-rerun", json={})) == (404, "not_found")
    assert _err(client.post("/api/scans/d1/ai-rerun", json={"triage": False, "review": False})) == (
        422,
        "validation_error",
    )
    assert _err(client.post("/api/scans/d1/ai-rerun", json={"triage": "yes"})) == (
        422,
        "validation_error",
    )
    assert _err(client.post("/api/scans/net1/ai-rerun", json={})) == (422, "unsupported_mode")
    assert _err(client.post("/api/scans/run1/ai-rerun", json={})) == (409, "scan_not_finished")
    fake_ollama.version = "0.34.3"
    r = client.post("/api/scans/d1/ai-rerun", json={})
    assert _err(r) == (409, "ai_unavailable") and "0.34.3" in r.json()["error"]["hint"]
    fake_ollama.version = "0.40.5"
    r = client.post("/api/scans/d1/ai-rerun", json={"review": False})
    assert r.status_code == 202 and r.json()["state"] == "queued"
    wait_until(
        lambda: client.get("/api/scans/d1").json()["ai"]["state"] in ("done", "skipped"), timeout=15
    )
    with sf() as s:
        assert s.get(AiRun, r.json()["ai_run_id"]).trigger == "rerun"


def test_busy_rerun_and_cancel_of_a_queued_run(fake_ollama, client, session_factory):
    add_scan(session_factory, "d1")
    rid = runs.create_run(
        session_factory,
        "d1",
        trigger="rerun",
        requested={"triage": True, "review": True},
        budget_s=600,
    )
    assert _err(client.post("/api/scans/d1/ai-rerun", json={})) == (409, "ai_busy")
    assert client.post("/api/scans/d1/ai-cancel", json={}).json() == {"status": "cancelling"}
    with session_factory() as s:
        assert (s.get(AiRun, rid).status, s.get(AiRun, rid).reason) == (
            "cancelled",
            "cancelled_by_user",
        )
    assert _err(client.post("/api/scans/d1/ai-cancel", json={})) == (409, "ai_not_running")
    assert _err(client.post("/api/scans/nope/ai-cancel", json={})) == (404, "not_found")


def test_worker_unavailable(fake_ollama, client, session_factory):
    add_scan(session_factory, "d1")
    client.app.state.runner = None
    assert _err(client.post("/api/scans/d1/ai-rerun", json={})) == (503, "worker_unavailable")
    assert _err(client.post("/api/ai/calibrate", json={})) == (503, "worker_unavailable")


def test_status_and_calibrate(fake_ollama, client, monkeypatch):
    body = client.get("/api/ai/status").json()
    assert (
        body["ready"],
        body["reason"],
        body["selected"],
        body["busy"],
        body["calibration_job"],
    ) == (True, None, "qwen2.5-coder:1.5b", None, "idle")
    assert body["ollama"] == {
        "reachable": True,
        "version": "0.40.5",
        "version_ok": True,
        "min_version": "0.40.4",
    }
    assert [(m["tag"], m["installed"], m["recommended"]) for m in body["models"]] == [
        ("qwen2.5-coder:7b", False, True),
        ("qwen2.5-coder:1.5b", True, False),
    ]
    assert client.post("/api/ai/calibrate", json={}).json() == {"status": "queued"}
    wait_until(
        lambda: client.get("/api/ai/status").json()["models"][1]["calibration"] is not None,
        timeout=15,
    )
    assert calibrate.last_error is None
    monkeypatch.setattr(client.app.state.runner, "busy", lambda: ("scan", "s9"))
    assert _err(client.post("/api/ai/calibrate", json={})) == (409, "ai_busy")
    assert client.get("/api/ai/status").json()["busy"] == {
        "kind": "scan",
        "key": "s9",
        "scan_id": "s9",
    }


def test_ai_calls_newest_first_without_warmup(fake_ollama, client, session_factory):
    add_scan(session_factory, "d1")
    fid = add_finding(session_factory, scan_id="d1")
    rid = runs.create_run(
        session_factory,
        "d1",
        trigger="scan",
        requested={"triage": True, "review": True},
        budget_s=600,
    )
    runs.update_run(session_factory, rid, model="qwen2.5-coder:1.5b")
    for kind, ids in (("warmup", []), ("triage", [fid]), ("review", [fid, 99]), ("triage", [99])):
        runs.record_call(
            session_factory,
            run_id=rid,
            scan_id="d1",
            kind=kind,
            attempt=1,
            finding_ids=ids,
            file="app.py",
            line_start=1,
            line_end=9,
            prompt=f"P-{kind}",
            response="{}",
            result=None,
            outcome="ok",
        )
    items = client.get(f"/api/findings/{fid}/ai/calls").json()["items"]
    assert [(i["kind"], i["prompt"], i["model"]) for i in items] == [
        ("review", "P-review", "qwen2.5-coder:1.5b"),
        ("triage", "P-triage", "qwen2.5-coder:1.5b"),
    ]
    assert _err(client.get("/api/findings/999999/ai/calls")) == (404, "not_found")
