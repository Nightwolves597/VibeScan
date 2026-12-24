from app.ai import persist, runs, serialize
from app.ai.schemas import TriageItem
from app.api.schemas import FindingAiOut, ScanAiOut
from app.db.models import Finding, FindingAi
from tests.ai_helpers import add_finding, add_scan

ITEM = TriageItem(
    ref=1,
    verdict="likely_false_positive",
    confidence="medium",
    reason="Test data only.",
    evidence_line=12,
    severity_change="lower_one",
    severity_reason="Only used in a test fixture.",
)


def test_finding_ai_shape_severity_change_and_stale(sf):
    fid = add_finding(sf, severity="high")
    with sf() as s:
        persist.upsert_triage(
            s,
            s.get(Finding, fid),
            run_id=None,
            model="qwen2.5-coder:1.5b",
            digest="sha256:d",
            item=ITEM,
            input_sha="a",
            version="triage-v1",
        )
        s.commit()
        out = serialize.finding_ai_loader(s, [fid, 999])
    assert list(out) == [fid]
    ai = FindingAiOut.model_validate(out[fid]).model_dump(mode="json", by_alias=True)
    assert ai["severity_change"] == {
        "from": "high",
        "to": "medium",
        "reason": "Only used in a test fixture.",
    }
    assert (ai["verdict"], ai["stale"], ai["suggestion"], ai["generated_at"][-1]) == (
        "likely_false_positive",
        False,
        False,
        "Z",
    )
    with sf() as s:
        s.get(
            FindingAi, fid
        ).triage_prompt_version = "triage-v0"  # an older prompt version is stale
        s.commit()
        assert serialize.finding_ai_loader(s, [fid])[fid]["stale"] is True


def test_scan_ai_block_with_and_without_a_run(sf):
    on = {"triage": True, "review": False}
    add_scan(sf, "queued1", status="running", ai_options={"triage": True, "review": True})
    add_scan(sf, "done1", status="done", ai_options=on)  # hook not finished yet: no hooks.ai record
    add_scan(
        sf,
        "failed_hook",
        status="done",
        ai_options=on,
        diagnostics={
            "hooks": {"ai": {"status": "failed", "duration_s": 0.1, "error": "RuntimeError: x"}}
        },
    )
    add_scan(
        sf,
        "skipped_hook",
        status="done",
        ai_options=on,
        diagnostics={"hooks": {"ai": {"status": "skipped", "duration_s": 0.0, "error": None}}},
    )
    add_scan(sf, "off", status="done")
    rid = runs.create_run(
        sf, "s1", trigger="rerun", requested={"triage": True, "review": True}, budget_s=600
    )
    counts = runs.empty_counts()
    counts["triage"].update(planned=12, done=3, carried=1)
    runs.update_run(
        sf, rid, counts=counts, eta_s=240, phase="ai_triage", status="running", used_s=110.4
    )
    with sf() as s:
        out = serialize.scan_ai_loader(
            s, ["s1", "queued1", "done1", "failed_hook", "skipped_hook", "off"]
        )
    s1 = ScanAiOut.model_validate(out["s1"])
    assert (s1.state, s1.done_count, s1.total, s1.eta_s, s1.used_s, s1.trigger) == (
        "running",
        4,
        12,
        240,
        110,
        "rerun",
    )
    assert (out["queued1"]["state"], out["queued1"]["run_id"], out["queued1"]["budget_s"]) == (
        "queued",
        None,
        600,
    )
    assert (out["done1"]["state"], out["done1"]["run_id"], out["done1"]["reason"]) == (
        "queued",
        None,
        None,
    )  # R40 window
    for sid in ("failed_hook", "skipped_hook"):
        assert (out[sid]["state"], out[sid]["reason"]) == ("skipped", "not_started")
    assert "off" not in out


def test_scan_ai_block_terminal_run_and_scans_without_a_block(sf):
    on = {"triage": False, "review": True}
    add_scan(
        sf,
        "ok_hook",
        status="done",
        ai_options=on,
        diagnostics={"hooks": {"ai": {"status": "ok", "duration_s": 0.1, "error": None}}},
    )
    add_scan(sf, "failed_scan", status="failed", ai_options=on)
    rid = runs.create_run(sf, "s1", trigger="scan", requested=on, budget_s=300)
    counts = runs.empty_counts()
    counts["review"].update(planned=5, done=2)
    runs.update_run(sf, rid, counts=counts, eta_s=90, used_s=42.6)
    runs.finish_run(sf, rid, "done", "budget_exhausted")
    with sf() as s:
        out = serialize.scan_ai_loader(s, ["s1", "ok_hook", "failed_scan"])
    s1 = ScanAiOut.model_validate(out["s1"])
    assert (s1.state, s1.reason, s1.eta_s, s1.used_s, s1.done_count, s1.total) == (
        "done",
        "budget_exhausted",
        None,
        43,
        2,
        5,
    )
    assert (out["ok_hook"]["state"], out["ok_hook"]["requested"]) == ("queued", on)
    assert "failed_scan" not in out
