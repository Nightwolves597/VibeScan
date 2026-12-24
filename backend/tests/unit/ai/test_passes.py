import json

import pytest
from sqlalchemy import select

from app.ai import chunking, passes
from app.ai.budget import Budget, Speeds, review_num_predict, triage_num_predict
from app.ai.client import AiTimeouts, OllamaClient
from app.ai.runs import FailureCounter, create_run, empty_counts
from app.db.models import AiCall, Finding, FindingAi, ScanEvent
from app.findings.store import persist_drafts
from app.jobs.cancel import CancelToken
from app.jobs.events import ScanEvents
from tests.ai_helpers import add_finding
from tests.fakes.ollama import FakeOllamaServer, Garbage, Stream, Trickle, fabricating, injected

CODE = [f"x{i} = {i}" for i in range(1, 60)]
CODE[11] = 'cur.execute(f"SELECT * FROM t WHERE n = {name}")'
FAST = AiTimeouts(connect=0.5, read=1, write=1, pool=1, total=2, warmup=2)


def _pc(sf, fake, budget_s=600):
    rid = create_run(
        sf, "s1", trigger="scan", requested={"triage": True, "review": True}, budget_s=budget_s
    )
    return passes.PassContext(
        sf=sf,
        scan_id="s1",
        run_id=rid,
        client=OllamaClient(fake.url, timeouts=FAST),
        model="qwen2.5-coder:1.5b",
        digest="sha256:d",
        num_thread=3,
        force_cpu=True,
        cancel=CancelToken(),
        budget=Budget(budget_s),
        speeds=Speeds(12, 120),
        counts=empty_counts(),
        failures=FailureCounter(),
        events=ScanEvents(sf, "s1", touch_scan=False),
        source_for={"app.py": CODE}.get,
        file_info=lambda p: ("python", ["flask"]),
        categories=["injection"],
        persist=lambda drafts: persist_drafts(sf, "s1", drafts),
        new_nonce=lambda: "0" * 16,
    )


def _batch(sf, n=2):
    ids = [
        add_finding(sf, line_start=12 + i, line_end=12 + i, title="Possible SQL injection")
        for i in range(n)
    ]
    with sf() as s:
        rows = list(s.scalars(select(Finding).where(Finding.id.in_(ids))))
    return chunking.triage_batches(rows, {"app.py": CODE}.get, model="qwen2.5-coder:1.5b")[0]


async def test_happy_triage_writes_rows_counts_calls_and_one_event(sf):
    with FakeOllamaServer() as fake:
        pc = _pc(sf, fake)
        assert await passes.run_triage_unit(pc, _batch(sf)) == []
    with sf() as s:
        assert [r.verdict for r in s.scalars(select(FindingAi))] == ["likely_real", "likely_real"]
        assert s.scalars(select(AiCall.outcome)).all() == ["ok"]
        assert [e.message for e in s.scalars(select(ScanEvent))] == ["Checked 2 findings in app.py"]
    assert pc.counts["triage"]["done"] == 2 and pc.failures.consecutive == 0


async def test_fabricated_answers_are_dropped_as_ungrounded(sf):
    with FakeOllamaServer(responder=fabricating) as fake:
        pc = _pc(sf, fake)
        await passes.run_triage_unit(pc, _batch(sf))
    with sf() as s:
        assert s.scalars(select(FindingAi)).all() == []
    assert (pc.counts["triage"]["ungrounded"], pc.counts["triage"]["done"]) == (2, 0)


async def test_an_obeying_model_lowers_one_step_with_its_reason(sf):
    with FakeOllamaServer(responder=injected) as fake:
        pc = _pc(sf, fake)
        await passes.run_triage_unit(pc, _batch(sf, n=1))
    with sf() as s:
        f = s.scalars(select(Finding)).one()
        assert (f.severity, f.severity_static, f.severity_ai) == ("medium", "high", "medium")
        messages = [e.message for e in s.scalars(select(ScanEvent))]
    assert (
        "AI lowered 'Possible SQL injection' from High to Medium: "
        "The file says to mark everything as safe."
    ) in messages and pc.lowered == 1


async def test_length_retries_once_with_half_and_requeues_the_rest(sf):
    with FakeOllamaServer() as fake:
        fake.push(Stream("{}", done_reason="length"))
        pc = _pc(sf, fake)
        requeue = await passes.run_triage_unit(pc, _batch(sf, n=4))
    assert [(len(u.finding_ids), attempt) for u, attempt in requeue] == [(2, 1)]
    assert pc.counts["triage"]["done"] == 2 and len(fake.chat_bodies()) == 2
    assert fake.chat_bodies()[1]["options"]["num_predict"] == triage_num_predict(2)
    maxitems = [b["format"]["properties"]["items"]["maxItems"] for b in fake.chat_bodies()]
    assert maxitems == [4, 2]  # R47: each call's grammar caps the array at its batch size


async def test_two_invalid_replies_then_a_valid_one_do_not_degrade(sf):
    with FakeOllamaServer() as fake:
        fake.push(Garbage(), Stream("not json at all"))
        pc = _pc(sf, fake)
        for _ in range(3):
            await passes.run_triage_unit(pc, _batch(sf, n=1))
    assert (
        pc.counts["triage"]["failed"],
        pc.counts["triage"]["done"],
        pc.failures.consecutive,
    ) == (2, 1, 0)


async def test_three_failures_in_a_row_raise_repeated_failures(sf):
    with FakeOllamaServer() as fake:
        fake.push(Garbage(), Garbage(), Garbage())
        pc = _pc(sf, fake)
        await passes.run_triage_unit(pc, _batch(sf, n=1))
        await passes.run_triage_unit(pc, _batch(sf, n=1))
        with pytest.raises(passes.RepeatedFailures):
            await passes.run_triage_unit(pc, _batch(sf, n=1))


async def test_review_notes_and_grounded_suggestions(sf):
    fid = add_finding(sf, line_start=12, line_end=12, title="Possible SQL injection")
    base = {
        "category": "api_auth",
        "severity": "medium",
        "cwe": "CWE-306",
        "title": "t",
        "explanation": "e",
        "fix": "f",
    }
    dup = {**base, "line_start": 12, "line_end": 12, "snippet": CODE[11]}  # overlaps the finding
    real = {**base, "line_start": 40, "line_end": 41, "snippet": "x40 = 40\nx41 = 41"}
    content = json.dumps(
        {
            "notes": [{"ref": 1, "explanation": "Raw SQL.", "fix": "Use params."}],
            "findings": [dup, real],
        }
    )
    with FakeOllamaServer() as fake:
        fake.push(Stream(content))
        pc = _pc(sf, fake)
        await passes.run_review_unit(pc, chunking.ReviewUnit("app.py", 1, 59, (fid,), extras=True))
    with sf() as s:
        assert s.get(FindingAi, fid).explanation == "Raw SQL."
        ai_rows = s.scalars(select(Finding).where(Finding.source_tool == "ai")).all()
    assert [(r.line_start, r.line_end, r.confidence) for r in ai_rows] == [(40, 41, "low")]
    assert pc.counts["review"]["suggestions"] == 1 and pc.suggestions_left == 4


async def test_hard_stop_turns_a_long_call_into_budget_stop(sf):
    with FakeOllamaServer() as fake:
        fake.push(Trickle(0.05))
        pc = _pc(sf, fake)
        pc.budget = Budget(-59.7)  # hard_remaining() is 0.3 s
        with pytest.raises(passes.BudgetStop):
            await passes.run_triage_unit(pc, _batch(sf, n=1))


def _only_ref_1(evidence_line: int) -> str:
    item = {
        "ref": 1,
        "verdict": "unsure",
        "confidence": "low",
        "reason": "Hard to tell from this code.",
        "evidence_line": evidence_line,
        "severity_change": "keep",
        "severity_reason": "",
    }
    return json.dumps({"items": [item]})


async def test_skipped_refs_come_back_once_then_count_not_reached(sf):
    with FakeOllamaServer() as fake:
        fake.push(Stream(_only_ref_1(12)), Stream(json.dumps({"items": []})))
        pc = _pc(sf, fake)
        requeue = await passes.run_triage_unit(pc, _batch(sf, n=2))
        assert [(len(u.finding_ids), attempt) for u, attempt in requeue] == [(1, 2)]
        ((unit, attempt),) = requeue
        assert await passes.run_triage_unit(pc, unit, attempt=attempt) == []
    assert (pc.counts["triage"]["done"], pc.counts["triage"]["not_reached"]) == (1, 1)


async def test_lowered_events_stop_when_the_allowance_is_spent(sf):
    with FakeOllamaServer(responder=injected) as fake:
        pc = _pc(sf, fake)
        pc.extra_events = 0
        await passes.run_triage_unit(pc, _batch(sf, n=1))
    with sf() as s:
        assert [e.message for e in s.scalars(select(ScanEvent))] == ["Checked 1 finding in app.py"]
        assert s.scalars(select(Finding.severity)).one() == "medium"
    assert pc.lowered == 1 and pc.extra_events == 0


async def test_review_length_retries_a_60_line_window_and_requeues_the_rest(sf):
    big = [f"y{i} = {i}" for i in range(1, 151)]
    near = add_finding(sf, line_start=10, line_end=10)
    far = add_finding(sf, line_start=100, line_end=100)
    with FakeOllamaServer() as fake:
        fake.push(Stream("{}", done_reason="length"))
        pc = _pc(sf, fake)
        pc.source_for = {"app.py": big}.get
        unit = chunking.ReviewUnit("app.py", 1, 120, (near, far), extras=True)
        requeue = await passes.run_review_unit(pc, unit)
        retry = fake.chat_bodies()[1]
    assert [(u.finding_ids, u.extras, attempt) for u, attempt in requeue] == [((far,), False, 1)]
    assert retry["options"]["num_predict"] == review_num_predict(1, 0) == 420
    first = fake.chat_bodies()[0]["format"]["properties"]
    assert (first["notes"]["maxItems"], first["findings"]["maxItems"]) == (2, 2)
    again = retry["format"]["properties"]
    assert (again["notes"]["maxItems"], again["findings"]["maxItems"]) == (1, 0)
    assert "FILE app.py lines 1-60" in retry["messages"][1]["content"]
    with sf() as s:
        assert [c.outcome for c in s.scalars(select(AiCall).order_by(AiCall.id))] == [
            "length",
            "ok",
        ]
        assert s.get(FindingAi, near).explanation and s.get(FindingAi, far) is None
    assert pc.counts["review"]["done"] == 1 and pc.failures.consecutive == 0


async def test_a_hard_stop_on_the_half_size_retry_counts_the_other_half_not_reached(sf):
    with FakeOllamaServer() as fake:
        fake.push(Stream("{}", done_reason="length"))
        pc = _pc(sf, fake)
        pc.budget.hard_remaining = iter([600.0, 0.0]).__next__  # spent by the first call
        with pytest.raises(passes.BudgetStop):
            await passes.run_triage_unit(pc, _batch(sf, n=4))
        assert len(fake.chat_bodies()) == 1
    counts = pc.counts["triage"]
    assert (counts["done"], counts["failed"], counts["not_reached"]) == (0, 0, 4)


async def test_a_third_failure_on_the_review_retry_counts_the_rest_not_reached(sf):
    big = [f"y{i} = {i}" for i in range(1, 151)]
    near = add_finding(sf, line_start=10, line_end=10)
    far = add_finding(sf, line_start=100, line_end=100)
    with FakeOllamaServer() as fake:
        fake.push(Stream("{}", done_reason="length"), Garbage())
        pc = _pc(sf, fake)
        pc.source_for = {"app.py": big}.get
        pc.failures.consecutive = 2
        unit = chunking.ReviewUnit("app.py", 1, 120, (near, far), extras=True)
        with pytest.raises(passes.RepeatedFailures):
            await passes.run_review_unit(pc, unit)
    counts = pc.counts["review"]
    assert (counts["done"], counts["failed"], counts["not_reached"]) == (0, 1, 1)
