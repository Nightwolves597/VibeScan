import importlib.util
import json
from pathlib import Path

import pytest
from sqlalchemy import select

from app.ai import job, models
from app.ai.models import GIB
from app.db.models import AiRun, Scan
from app.intake.workspace import remove_tree
from tests.ai_helpers import FAST, WARMUP_OK, start_scan, wait_for_ai, wait_until
from tests.conftest import FIXTURE_PROJECTS
from tests.fakes.ollama import FakeOllamaServer, Stall, Stream
from tests.helpers import wait_for_scan, zip_project

pytestmark = pytest.mark.skipif(
    importlib.util.find_spec("bandit") is None, reason="bandit not installed"
)


@pytest.fixture(autouse=True)
def fast_ai(monkeypatch):
    monkeypatch.setattr(job, "TIMEOUTS", FAST)
    monkeypatch.setattr(models, "available_ram", lambda: 64 * GIB)
    monkeypatch.setattr(models, "total_ram", lambda: 32 * GIB)


def _flask(tmp_path):
    return zip_project(tmp_path, FIXTURE_PROJECTS / "flask-vibe")


def test_no_request_leaves_loopback_even_with_proxies_set(
    fake_ollama, client, session_factory, tmp_path, monkeypatch
):
    with FakeOllamaServer() as sink:
        for var in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy"):
            monkeypatch.setenv(var, sink.url)
        run = wait_for_ai(session_factory, start_scan(client, _flask(tmp_path)))
    assert run.status == "done" and sink.seen == [] and len(fake_ollama.chat_bodies()) >= 2


def test_rerun_while_a_scan_is_queued_waits_its_turn(
    fake_ollama, client, session_factory, tmp_path
):
    c = start_scan(client, _flask(tmp_path), ai=False)
    wait_for_scan(client, c)
    fake_ollama.push(Stream(WARMUP_OK), Stall(30))
    a = start_scan(client, _flask(tmp_path))
    wait_until(
        lambda: len(fake_ollama.chat_bodies()) >= 2, timeout=15
    )  # A's AI job holds the worker
    b = start_scan(client, _flask(tmp_path), ai=False)
    assert client.get(f"/api/scans/{b}").json()["waiting_for"] == {
        "kind": "ai_run",
        "scan_id": a,
        "display_name": "flask-vibe.zip",
    }
    assert client.post(f"/api/scans/{c}/ai-rerun", json={}).status_code == 202
    assert client.get(f"/api/scans/{c}").json()["ai"]["state"] == "queued"
    assert client.app.state.runner.pending() == [("scan", b), ("ai_run", f"ai:{c}")]
    assert client.post(f"/api/scans/{a}/ai-cancel", json={}).json() == {"status": "cancelling"}
    run_c = wait_for_ai(session_factory, c)
    with session_factory() as s:
        b_done = s.get(Scan, b).finished_at
        assert s.get(AiRun, run_c.id).started_at >= b_done
    assert wait_for_ai(session_factory, a).status == "cancelled" and run_c.status == "done"


def test_delete_during_a_rerun_stops_it_quietly(fake_ollama, client, session_factory, tmp_path):
    d = start_scan(client, _flask(tmp_path), ai=False)
    wait_for_scan(client, d)
    fake_ollama.push(Stream(WARMUP_OK), Stall(30))
    assert client.post(f"/api/scans/{d}/ai-rerun", json={}).status_code == 202
    wait_until(lambda: len(fake_ollama.chat_bodies()) >= 2, timeout=15)
    assert client.delete(f"/api/scans/{d}").status_code == 204
    with session_factory() as s:
        assert s.scalars(select(AiRun).where(AiRun.scan_id == d)).all() == []
    nxt = start_scan(client, _flask(tmp_path), ai=False)
    assert wait_for_scan(client, nxt)["status"] == "done"  # the worker was not left stuck


def test_rerun_after_the_workspace_is_gone_triages_but_skips_review(
    fake_ollama, client, session_factory, tmp_path
):
    d = start_scan(client, _flask(tmp_path), ai=False)
    wait_for_scan(client, d)
    with session_factory() as s:
        remove_tree(Path(s.get(Scan, d).workspace_path))
    assert client.post(f"/api/scans/{d}/ai-rerun", json={}).status_code == 202
    run = wait_for_ai(session_factory, d)
    counts = json.loads(run.counts_json)
    assert (run.status, run.reason) == ("done", "workspace_missing")
    assert counts["triage"]["done"] >= 1 and counts["review"]["planned"] == 0


def test_force_rerun_redoes_carried_work(fake_ollama, client, session_factory, tmp_path):
    first = start_scan(client, _flask(tmp_path))
    wait_for_ai(session_factory, first)
    second = start_scan(client, _flask(tmp_path))
    wait_for_ai(session_factory, second)
    before = len(fake_ollama.chat_bodies())
    assert client.post(f"/api/scans/{second}/ai-rerun", json={"force": True}).status_code == 202
    wait_until(
        lambda: client.get(f"/api/scans/{second}").json()["ai"]["state"] == "done", timeout=20
    )
    assert (
        sum(b["format"]["required"] == ["items"] for b in fake_ollama.chat_bodies()[before:]) >= 1
    )
