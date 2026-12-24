"""A verbose small model (the preview's qwen2.5-coder:1.5b) against the output caps (R47)."""

import json
import math
from collections import deque

import pytest
from sqlalchemy import select

from app.ai import budget, chunking, passes, schemas
from app.db.models import AiCall, Finding, FindingAi
from tests.ai_helpers import add_finding
from tests.fakes.ollama import FakeOllamaServer, Stream, chatty, chatty_tokens
from tests.unit.ai.test_passes import CODE, _batch, _pc

LINES = (5, 12, 20, 30, 40, 50)


def _old_triage_num_predict(n: int) -> int:
    return 60 + 90 * n  # before R47


def _old_review_num_predict(refs: int, extras: int) -> int:
    return 120 + 220 * refs + 150 * extras  # before R47


def _uncapped(schema: object) -> object:
    """A grammar as it was before R47: no maxLength, no maxItems."""
    if isinstance(schema, dict):
        return {k: _uncapped(v) for k, v in schema.items() if k not in ("maxLength", "maxItems")}
    return schema


def _six_findings(sf) -> list[Finding]:
    ids = [add_finding(sf, line_start=n, line_end=n, title="Possible SQL injection") for n in LINES]
    with sf() as s:
        return list(s.scalars(select(Finding).where(Finding.id.in_(ids)).order_by(Finding.id)))


async def _drain(pc, rows: list[Finding]) -> None:
    """Run triage then review like the job loop does: requeued work goes back to the front."""
    source = {"app.py": CODE}.get
    model = "qwen2.5-coder:1.5b"
    queue: deque = deque((u, 1) for u in chunking.triage_batches(rows, source, model=model))
    queue.extend((u, 1) for u in chunking.review_units({"app.py": rows}, source, model=model))
    while queue:
        unit, attempt = queue.popleft()
        if isinstance(unit, chunking.TriageBatch):
            requeue = await passes.run_triage_unit(pc, unit, attempt=attempt)
        else:
            requeue = await passes.run_review_unit(pc, unit, attempt=attempt)
        queue.extendleft(reversed(requeue))


def test_a_chatty_item_at_its_grammar_caps_needs_more_than_the_old_allowance():
    item = {
        "ref": 1,
        "verdict": "likely_false_positive",
        "confidence": "medium",
        "reason": "r" * schemas.REASON_MAX,
        "evidence_line": 12345,
        "severity_change": "lower_one",
        "severity_reason": "s" * schemas.SEVERITY_REASON_MAX,
    }
    one = chatty_tokens(json.dumps({"items": [item]}, indent=2))
    five = chatty_tokens(json.dumps({"items": [item] * 5}, indent=2))
    assert one > _old_triage_num_predict(1) and five > _old_triage_num_predict(5)
    assert one <= budget.triage_num_predict(1) and five <= budget.triage_num_predict(5)
    note = {"ref": 1, "explanation": "e" * schemas.EXPLANATION_MAX, "fix": "f" * schemas.FIX_MAX}
    notes = chatty_tokens(json.dumps({"notes": [note] * 3, "findings": []}, indent=2))
    assert notes <= budget.review_num_predict(3, 0)


async def test_old_caps_degrade_a_chatty_model(sf, monkeypatch):
    monkeypatch.setattr(passes, "triage_num_predict", _old_triage_num_predict)
    monkeypatch.setattr(passes, "review_num_predict", _old_review_num_predict)
    monkeypatch.setattr(passes, "triage_grammar", lambda n: _uncapped(schemas.TRIAGE_GRAMMAR))
    monkeypatch.setattr(passes, "review_grammar", lambda r, e: _uncapped(schemas.REVIEW_GRAMMAR))
    monkeypatch.setattr(passes, "salvage_triage", lambda content, refs: None)
    monkeypatch.setattr(passes, "salvage_review", lambda content, refs, extras_cap: None)
    rows = _six_findings(sf)
    with FakeOllamaServer(responder=chatty) as fake:
        pc = _pc(sf, fake)
        with pytest.raises(passes.RepeatedFailures):
            await _drain(pc, rows)
    with sf() as s:
        assert set(s.scalars(select(AiCall.outcome))) == {"length"}
        assert s.scalars(select(FindingAi)).all() == []


async def test_new_caps_complete_a_six_finding_triage_and_review_run(sf):
    rows = _six_findings(sf)
    with FakeOllamaServer(responder=chatty) as fake:
        pc = _pc(sf, fake)
        await _drain(pc, rows)
        bodies = fake.chat_bodies()
    counts = pc.counts
    assert (counts["triage"]["done"], counts["review"]["done"]) == (6, 6)
    assert counts["triage"]["failed"] == counts["review"]["failed"] == 0
    with sf() as s:
        assert set(s.scalars(select(AiCall.outcome))) == {"ok"}
        rows_ai = s.scalars(select(FindingAi)).all()
    assert len(rows_ai) == 6 and all(r.verdict and r.explanation for r in rows_ai)
    assert all(len(r.verdict_reason) <= schemas.REASON_MAX for r in rows_ai)
    triage_caps = [
        b["options"]["num_predict"] for b in bodies if "items" in b["format"]["required"]
    ]
    assert triage_caps == [budget.triage_num_predict(5), budget.triage_num_predict(1)]


async def test_a_single_item_cut_by_length_is_retried_once_with_a_larger_cap(sf):
    with FakeOllamaServer() as fake:
        fake.push(Stream('{\n  "items": [\n    {\n      "ref": 1,', done_reason="length"))
        pc = _pc(sf, fake)
        assert await passes.run_triage_unit(pc, _batch(sf, n=1)) == []
        caps = [b["options"]["num_predict"] for b in fake.chat_bodies()]
    assert caps == [budget.triage_num_predict(1), math.ceil(budget.triage_num_predict(1) * 1.5)]
    with sf() as s:
        calls = s.scalars(select(AiCall).order_by(AiCall.id)).all()
    assert [(c.attempt, c.outcome) for c in calls] == [(1, "length"), (2, "ok")]
    assert pc.counts["triage"]["done"] == 1 and pc.failures.consecutive == 0


async def test_a_single_item_still_cut_after_the_larger_cap_fails_once(sf):
    with FakeOllamaServer() as fake:
        fake.push(Stream("{", done_reason="length"), Stream("{", done_reason="length"))
        pc = _pc(sf, fake)
        assert await passes.run_triage_unit(pc, _batch(sf, n=1)) == []
        assert len(fake.chat_bodies()) == 2
    assert pc.counts["triage"]["failed"] == 1 and pc.failures.consecutive == 1


async def test_the_half_retry_keeps_the_per_item_allowance_and_boosts_a_single_item(sf):
    with FakeOllamaServer() as fake:
        fake.push(Stream("{", done_reason="length"), Stream("{", done_reason="length"))
        pc = _pc(sf, fake)
        requeue = await passes.run_triage_unit(pc, _batch(sf, n=2))
        caps = [b["options"]["num_predict"] for b in fake.chat_bodies()]
    per_item = budget.triage_num_predict(2) - budget.triage_num_predict(1)
    assert per_item == budget.triage_num_predict(1) - budget.triage_num_predict(0)
    assert caps == [
        budget.triage_num_predict(2),
        budget.triage_num_predict(1),
        math.ceil(budget.triage_num_predict(1) * 1.5),
    ]
    with sf() as s:
        assert [c.attempt for c in s.scalars(select(AiCall).order_by(AiCall.id))] == [1, 2, 3]
    assert [(len(u.finding_ids), a) for u, a in requeue] == [(1, 1)]
    assert pc.counts["triage"]["done"] == 1


async def test_a_single_review_ref_cut_after_the_window_retry_gets_a_larger_cap(sf):
    fid = add_finding(sf, line_start=12, line_end=12)
    with FakeOllamaServer() as fake:
        fake.push(Stream("{", done_reason="length"), Stream("{", done_reason="length"))
        pc = _pc(sf, fake)
        unit = chunking.ReviewUnit("app.py", 1, 59, (fid,), extras=True)
        assert await passes.run_review_unit(pc, unit) == []
        caps = [b["options"]["num_predict"] for b in fake.chat_bodies()]
    assert caps == [
        budget.review_num_predict(1, 2),
        budget.review_num_predict(1, 0),
        math.ceil(budget.review_num_predict(1, 0) * 1.5),
    ]
    with sf() as s:
        calls = s.scalars(select(AiCall).order_by(AiCall.id)).all()
        assert s.get(FindingAi, fid).explanation
    assert [(c.attempt, c.outcome) for c in calls] == [(1, "length"), (2, "length"), (3, "ok")]
    assert pc.counts["review"]["done"] == 1 and pc.failures.consecutive == 0


def _pretty_triage(refs: list[int], line: int) -> str:
    items = [
        {
            "ref": ref,
            "verdict": "likely_real",
            "confidence": "medium",
            "reason": "The value on this line reaches the query unchanged.",
            "evidence_line": line + ref - 1,
            "severity_change": "keep",
            "severity_reason": "",
        }
        for ref in refs
    ]
    return json.dumps({"items": items}, indent=2)


async def test_a_reply_cut_after_complete_items_keeps_them_and_requeues_only_the_rest(sf):
    whole = _pretty_triage([1, 2, 3], 12)
    cut = whole[: whole.index('"ref": 3') + 12]  # items 1 and 2 complete, item 3 torn
    with FakeOllamaServer() as fake:
        fake.push(Stream(cut, done_reason="length"))
        pc = _pc(sf, fake)
        batch = _batch(sf, n=3)
        requeue = await passes.run_triage_unit(pc, batch)
        assert len(fake.chat_bodies()) == 1  # no half retry: the rest goes back on the queue
    assert [(u.finding_ids, a) for u, a in requeue] == [((batch.finding_ids[2],), 2)]
    with sf() as s:
        assert sorted(r.finding_id for r in s.scalars(select(FindingAi))) == sorted(
            batch.finding_ids[:2]
        )
        assert s.scalars(select(AiCall.outcome)).all() == ["length"]
    assert pc.counts["triage"]["done"] == 2 and pc.failures.consecutive == 0


async def test_a_review_reply_cut_inside_the_notes_keeps_the_complete_notes(sf):
    ids = [add_finding(sf, line_start=n, line_end=n) for n in (10, 12, 14)]
    notes = [{"ref": r, "explanation": "Raw SQL.", "fix": "Use params."} for r in (1, 2, 3)]
    whole = json.dumps({"notes": notes, "findings": []}, indent=2)
    cut = whole[: whole.index('"ref": 3')]
    with FakeOllamaServer() as fake:
        fake.push(Stream(cut, done_reason="length"))
        pc = _pc(sf, fake)
        unit = chunking.ReviewUnit("app.py", 1, 59, tuple(ids), extras=True)
        requeue = await passes.run_review_unit(pc, unit)
        assert len(fake.chat_bodies()) == 1
    assert [(u.finding_ids, u.extras, a) for u, a in requeue] == [((ids[2],), False, 2)]
    with sf() as s:
        assert sorted(r.finding_id for r in s.scalars(select(FindingAi))) == ids[:2]
    assert pc.counts["review"]["done"] == 2 and pc.failures.consecutive == 0


def test_salvage_reads_only_complete_array_elements():
    keys = ("notes", "findings")
    assert schemas.salvage('{"notes": [{"ref": 1}, {"ref": 2}], "findings": [{"a"', keys) == {
        "notes": [{"ref": 1}, {"ref": 2}],
        "findings": [],
    }
    assert schemas.salvage('{"items": [{"ref": 1}, {"re', ("items",)) == {"items": [{"ref": 1}]}
    assert schemas.salvage('{"items": [{"ref": 1}]', ("items",)) == {"items": [{"ref": 1}]}
    for torn in ("", "{", '{"items": [', '{"items": [{"ref"', '{"other": [{}]}', "[1, 2]"):
        assert schemas.salvage(torn, ("items",)) is None
