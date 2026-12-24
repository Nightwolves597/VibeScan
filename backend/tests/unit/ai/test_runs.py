import json

import pytest

from app.ai import runs
from app.ai.budget import Speeds
from app.ai.client import ChatResult
from app.db.models import AiCall, AiRun


def test_run_lifecycle_and_terminal_guard(sf):
    rid = runs.create_run(
        sf, "s1", trigger="rerun", requested={"triage": True, "review": False}, budget_s=600
    )
    with sf() as s:
        assert runs.active_run(s, "s1").id == rid
    start = {
        "model": "qwen2.5-coder:1.5b",
        "digest": "sha256:x",
        "ollama_version": "0.40.5",
        "speeds": Speeds(12, 120),
    }
    assert runs.start_run(sf, rid, **start) is True
    assert runs.start_run(sf, rid, **start) is False  # only a queued run starts
    assert runs.is_terminal(sf, rid) is False
    runs.update_run(sf, rid, phase="ai_triage", eta_s=40, counts={**runs.empty_counts()})
    assert runs.finish_run(sf, rid, "done", "budget_exhausted") is True
    assert runs.finish_run(sf, rid, "cancelled") is False
    with pytest.raises(ValueError):
        runs.finish_run(sf, rid, "running")
    with sf() as s:
        run = s.get(AiRun, rid)
        assert (run.status, run.reason, run.trigger, run.phase) == (
            "done",
            "budget_exhausted",
            "rerun",
            "ai_triage",
        )
        assert run.finished_at is not None and runs.active_run(s, "s1") is None
    assert runs.is_terminal(sf, rid) is True


def test_a_run_cancelled_while_queued_never_starts(sf):
    rid = runs.create_run(
        sf, "s1", trigger="scan", requested={"triage": True, "review": True}, budget_s=600
    )
    assert runs.finish_run(sf, rid, "cancelled", "cancelled_by_user") is True
    assert not runs.start_run(
        sf, rid, model="m", digest=None, ollama_version=None, speeds=Speeds(12, 120)
    )
    with sf() as s:
        run = s.get(AiRun, rid)
        assert (run.status, run.started_at, run.model) == ("cancelled", None, None)


def test_record_call_truncates_and_counts(sf):
    rid = runs.create_run(
        sf, "s1", trigger="scan", requested={"triage": True, "review": True}, budget_s=600
    )
    res = ChatResult("{}", "stop", 400, 120, 1, 1, 2, 2, 0.5)
    runs.record_call(
        sf,
        run_id=rid,
        scan_id="s1",
        kind="triage",
        attempt=1,
        finding_ids=[1, 2],
        file="app.py",
        line_start=1,
        line_end=28,
        prompt="p" * 60_000,
        response="r",
        result=res,
        outcome="ok",
    )
    runs.record_call(
        sf,
        run_id=rid,
        scan_id="s1",
        kind="triage",
        attempt=2,
        finding_ids=[1],
        file="app.py",
        line_start=1,
        line_end=28,
        prompt="p",
        response="",
        result=None,
        outcome="timeout",
    )
    with sf() as s:
        run, calls = s.get(AiRun, rid), s.query(AiCall).order_by(AiCall.id).all()
    assert (run.calls_ok, run.calls_failed, run.tokens_prompt, run.tokens_eval) == (1, 1, 400, 120)
    assert len(calls[0].prompt_text) == runs.PROMPT_TEXT_MAX
    assert calls[0].prompt_text.endswith(runs.TRUNCATED)
    assert json.loads(calls[0].finding_ids_json) == [1, 2] and calls[1].outcome == "timeout"


def test_failure_counter_and_startup_sweep(sf, settings):
    c = runs.FailureCounter()
    assert [c.failed(), c.failed()] == [False, False]
    c.ok()
    assert [c.failed(), c.failed(), c.failed()] == [False, False, True]
    rid = runs.create_run(
        sf, "s1", trigger="scan", requested={"triage": True, "review": True}, budget_s=600
    )
    assert runs.sweep_unfinished(sf, settings) == 1
    with sf() as s:
        assert (s.get(AiRun, rid).status, s.get(AiRun, rid).reason) == (
            "degraded",
            "server_stopped",
        )
