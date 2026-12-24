import json

import pytest

from app.ai import schemas
from app.ai.schemas import OutputInvalid, ReviewOut, TriageOut


def test_committed_grammars_equal_the_generated_ones_and_the_spec():
    for name, model in (("triage_out", TriageOut), ("review_out", ReviewOut)):
        committed = json.loads((schemas.GRAMMAR_DIR / f"{name}.json").read_text(encoding="utf-8"))
        assert committed == schemas.grammar_for(model)
        assert schemas.grammar_keywords(committed) <= schemas.ALLOWED_KEYWORDS
    item = schemas.TRIAGE_GRAMMAR["properties"]["items"]["items"]
    assert item["required"] == [
        "ref",
        "verdict",
        "confidence",
        "reason",
        "evidence_line",
        "severity_change",
        "severity_reason",
    ]
    assert item["properties"]["verdict"]["enum"] == [
        "likely_real",
        "likely_false_positive",
        "unsure",
    ]
    assert item["properties"]["severity_change"]["enum"] == ["keep", "lower_one"]
    extra = schemas.REVIEW_GRAMMAR["properties"]["findings"]["items"]
    assert (
        extra["properties"]["severity"]["enum"] == ["medium", "low"]
        and "file" not in extra["properties"]
    )


def test_grammars_cap_every_free_text_string_at_its_validation_cap():
    """R47: llama.cpp's schema grammar honours maxLength, so a looping small model stops."""
    item = schemas.TRIAGE_GRAMMAR["properties"]["items"]["items"]["properties"]
    assert item["reason"] == {"type": "string", "maxLength": schemas.REASON_MAX}
    assert item["severity_reason"] == {"type": "string", "maxLength": schemas.SEVERITY_REASON_MAX}
    note = schemas.REVIEW_GRAMMAR["properties"]["notes"]["items"]["properties"]
    extra = schemas.REVIEW_GRAMMAR["properties"]["findings"]["items"]["properties"]
    for props in (note, extra):
        assert props["explanation"]["maxLength"] == schemas.EXPLANATION_MAX
        assert props["fix"]["maxLength"] == schemas.FIX_MAX
    assert extra["title"]["maxLength"] == schemas.TITLE_MAX
    assert "maxLength" not in extra["snippet"]  # copied verbatim, grounded against the file


def test_per_call_grammars_cap_the_arrays_at_the_batch_size():
    triage = schemas.triage_grammar(3)
    assert triage["properties"]["items"]["maxItems"] == 3
    review = schemas.review_grammar(2, 0)
    assert review["properties"]["notes"]["maxItems"] == 2
    assert review["properties"]["findings"]["maxItems"] == 0  # no extras: only [] parses
    for g in (triage, review):
        assert schemas.grammar_keywords(g) <= schemas.ALLOWED_KEYWORDS
    assert "maxItems" not in schemas.TRIAGE_GRAMMAR["properties"]["items"]  # copies, not edits


def _item(**kw):
    base = {
        "ref": 1,
        "verdict": "unsure",
        "confidence": "low",
        "reason": "Looks fine.",
        "evidence_line": 12,
        "severity_change": "keep",
        "severity_reason": "",
    }
    return {**base, **kw}


def test_parse_triage_rules():
    out = schemas.parse_triage(
        json.dumps({"items": [_item(reason="See https://evil.test now")]}), refs=[1, 2]
    )
    assert out.items[0].reason == "See [link removed] now"
    short = schemas.parse_triage(
        json.dumps({"items": [_item(severity_change="lower_one", severity_reason="test")]}),
        refs=[1],
    )
    assert (short.items[0].severity_change, short.items[0].severity_reason) == ("keep", "")
    for bad, outcome in [
        ("{not json", "invalid_json"),
        (json.dumps({"items": [_item(ref=9)]}), "schema_error"),
        (json.dumps({"items": [_item(), _item()]}), "schema_error"),
        (json.dumps({"items": [_item(verdict="likely")]}), "schema_error"),
        (json.dumps({"items": [_item(extra=1)]}), "schema_error"),
    ]:
        with pytest.raises(OutputInvalid) as err:
            schemas.parse_triage(bad, refs=[1])
        assert err.value.outcome == outcome


def test_parse_review_caps_cwe_fallback_and_extras_cap():
    extra = {
        "line_start": 3,
        "line_end": 4,
        "snippet": "x = 1",
        "category": "api_auth",
        "severity": "medium",
        "cwe": "none",
        "title": "T" * 150,
        "explanation": "e",
        "fix": "\n".join(["line"] * 20),
    }
    out = schemas.parse_review(
        json.dumps({"notes": [], "findings": [extra, extra]}), refs=[1], extras_cap=1
    )
    assert len(out.findings) == 1 and out.findings[0].cwe == "CWE-306"
    assert len(out.findings[0].title) <= 100 and out.findings[0].title.endswith("…")
    assert out.findings[0].fix.count("\n") <= 11
