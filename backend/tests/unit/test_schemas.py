import json
import typing
from datetime import UTC, datetime

import pytest
from pydantic import BaseModel, ValidationError

from app.api import schemas as s
from app.api.serializers import event_to_out
from app.db.models import ScanEvent

HEALTH = {
    "status": "ok",
    "db": True,
    "schema_ok": True,
    "data_dir": "/Users/x/vibescan/data",
    "ollama": {
        "reachable": False,
        "version": None,
        "model": None,
        "tok_s": None,
        "cpu_only": True,
        "models": [],
        "version_ok": None,
        "ai_ready": False,
        "ai_reason": None,
        "server": None,
    },
    "semgrep": {
        "available": False,
        "version": None,
        "reason": "not installed",
        "rules_available": None,
        "rule_count": None,
        "rules_fetched_at": None,
    },
    "bandit": {"available": True, "version": "1.9.4"},
}
CATEGORY = {
    "id": "injection",
    "label": "Injection / SQL injection",
    "owasp": "A03:2021",
    "description": "SQL, NoSQL, command and template injection.",
    "available": True,
    "detectors": ["bandit"],
}
SETTINGS = {
    "model_tag": "qwen2.5-coder:7b",
    "ai_server": None,
    "ai_force_cpu": True,
    "allow_dns_live": False,
    "ai_time_budget_min": 10,
    "retention_hours": 24,
    "theme": "system",
    "glass": "floating",
    "display_name": "",
    "network_enabled": True,
}
UPLOAD = {
    "upload_id": "0199e4b2c3d4" + "a" * 14,
    "display_name": "flask-vibe.zip",
    "size_bytes": 4096,
    "sha256": "ab" * 32,
    "kind": "zip",
    "entry_count": 12,
    "declared_bytes": 30000,
    "skipped": [{"name": "node_modules/x.js", "reason": "skipped_dir:node_modules"}],
    "nested_archives": ["vendor/lib.jar"],
}
SCAN_CREATE = {
    "upload_id": "0199e4b2c3d4" + "a" * 14,
    "mode": "targeted",
    "categories": ["injection", "jwt"],
    "ai": {"triage": False, "review": False},
    "project_id": None,
}
EVENT = {
    "ts": "2026-10-16T12:00:00Z",
    "phase": "bandit",
    "level": "info",
    "message": "Bandit finished",
    "progress_pct": 80,
    "type": None,
    "finding_id": None,
    "title": None,
    "severity": None,
    "file": None,
    "line": None,
}
SCAN = {
    "id": "0199e4b2c3d4" + "b" * 14,
    "upload_id": "0199e4b2c3d4" + "a" * 14,
    "display_name": "flask-vibe.zip",
    "mode": "full",
    "categories": [],
    "status": "done",
    "phase": "done",
    "progress_pct": 100,
    "created_at": "2026-10-16T12:00:00Z",
    "started_at": "2026-10-16T12:00:01Z",
    "finished_at": "2026-10-16T12:00:09Z",
    "error": None,
    "summary": {"risk": 12.5, "grade": "B", "total": 3},
    "coverage": {"injection": "ran"},
    "events": [EVENT],
    "project_id": None,
    "project_name": None,
    "ai": None,
    "waiting_for": None,
    "code_available": True,
    "kind": "code",
    "target": None,
    "network": None,
    "email": None,
    "routes": None,
}
FINDING = {
    "id": 7,
    "scan_id": "0199e4b2c3d4" + "b" * 14,
    "category": "injection",
    "title": "Hardcoded SQL expressions",
    "severity": "high",
    "severity_static": "high",
    "severity_ai": None,
    "confidence": "medium",
    "cwe": "CWE-89",
    "owasp": "A03:2021",
    "file": "app.py",
    "line_start": 42,
    "line_end": 42,
    "snippet": "cur.execute(q)",
    "context": ["q = f'...'", "cur.execute(q)"],
    "evidence": {"tool": "bandit", "test_id": "B608"},
    "remediation": "Use parameters.",
    "source_tool": "bandit",
    "rule_id": "B608",
    "ai_verdict": None,
    "grounded": None,
    "status": "open",
    "note": None,
    "status_changed_at": None,
    "resolved_at": None,
    "ai": None,
}
DIAGNOSTICS = {
    "files": [
        {
            "rel_path": "app.py",
            "language": "python",
            "size_bytes": 120,
            "line_count": 9,
            "skipped_reason": None,
        }
    ],
    "events": [EVENT],
    "scanner": {
        "bandit": {
            "returncode": 0,
            "duration_s": 1.25,
            "timed_out": False,
            "killed_for_memory": False,
            "errors": [],
            "status": None,
            "skip_code": None,
            "files_scanned": None,
        }
    },
    "hooks": {},
    "extra": {},
}
ERROR = {"error": {"code": "not_found", "message": "No such scan", "hint": "Refresh the list"}}

FINDING_AI = {
    "verdict": "likely_false_positive",
    "confidence": "high",
    "reason": "The password is a placeholder in a test fixture.",
    "explanation": "This file only builds test data, so the value never reaches users.",
    "fix": "Keep it, or read it from an environment variable in tests too.",
    "severity_change": {"from": "high", "to": "medium", "reason": "Only used in a test fixture"},
    "grounding": "grounded",
    "model": "qwen2.5-coder:1.5b",
    "model_digest": "sha256:" + "ab" * 32,
    "triage_prompt_version": "triage-v1",
    "review_prompt_version": "review-v1",
    "generated_at": "2026-10-30T12:00:00Z",
    "carried_from_scan_id": None,
    "stale": False,
    "suggestion": False,
}
COUNTS = {"planned": 4, "done": 3, "carried": 0, "ungrounded": 1, "failed": 0, "not_reached": 0}
SCAN_AI = {
    "state": "running",
    "done_count": 3,
    "total": 12,
    "eta_s": 240,
    "reason": None,
    "run_id": 1,
    "trigger": "scan",
    "phase": "ai_triage",
    "model": "qwen2.5-coder:1.5b",
    "requested": {"triage": True, "review": True},
    "triage": COUNTS,
    "review": {**COUNTS, "suggestions": 1},
    "budget_s": 600,
    "used_s": 110,
    "gen_tok_s": 12.5,
    "started_at": "2026-10-30T12:00:00Z",
    "finished_at": None,
}
WAITING_FOR = {"kind": "ai_run", "scan_id": "0199e4b2c3d4" + "c" * 14, "display_name": "shop.zip"}
TOP_RULE = {
    "rule_id": "B608",
    "scanner": "bandit",
    "count": 2,
    "title": "SQL",
    "sample_finding_id": 7,
}
HOOK_DIAG = {"status": "failed", "duration_s": 0.5, "error": "RuntimeError: x"}
FINDING_EVENT = {
    "ts": "2026-10-29T12:00:00Z",
    "phase": "scan",
    "level": "info",
    "message": "SQL injection",
    "progress_pct": None,
    "type": "finding",
    "finding_id": 7,
    "title": "SQL injection",
    "severity": "high",
    "file": "db.py",
    "line": 3,
}

ROUND_TRIPS: list[tuple[type[BaseModel], dict]] = [
    (s.HealthOut, HEALTH),
    (s.CategoryOut, CATEGORY),
    (s.SettingsOut, SETTINGS),
    (s.UploadOut, UPLOAD),
    (s.ScanCreateIn, SCAN_CREATE),
    (s.ScanCreatedOut, {"scan_id": "0199e4b2c3d4" + "b" * 14}),
    (s.ScanEventOut, EVENT),
    (s.ScanOut, SCAN),
    (s.ScansListOut, {"items": [SCAN]}),
    (s.FindingOut, FINDING),
    (s.FindingsPage, {"total": 1, "items": [FINDING]}),
    (s.FindingPatchIn, {"status": "false_positive", "note": "test fixture"}),
    (s.DiagnosticsOut, DIAGNOSTICS),
    (s.ErrorEnvelope, ERROR),
]
ROUND_TRIPS += [
    (s.FindingAiOut, FINDING_AI),
    (s.ScanAiOut, SCAN_AI),
    (s.FindingOut, {**FINDING, "ai": FINDING_AI}),
    (s.ScanOut, {**SCAN, "ai": SCAN_AI}),
    (s.ScanOut, {**SCAN, "status": "queued", "waiting_for": WAITING_FOR}),
    (s.TopRuleOut, TOP_RULE),
    (s.DiagnosticsOut, {**DIAGNOSTICS, "hooks": {"ai": HOOK_DIAG}}),
]
NETWORK_SCAN = {
    **SCAN,
    "kind": "network",
    "mode": "network",
    "upload_id": None,
    "display_name": "nas.local",
    "project_id": None,
    "project_name": None,
    "code_available": False,
    "target": {
        "mode": "host",
        "label": "nas.local",
        "host": "nas.local",
        "target_key": "nas.local",
        "ip": "192.168.1.20",
        "scope": "private",
    },
    "network": {"targets": 1, "open_ports": 3, "worst_tls_grade": "C"},
}
EMAIL_SCAN = {
    **SCAN,
    "kind": "email",
    "mode": "email",
    "upload_id": None,
    "display_name": "Email · shop.dev",
    "project_id": None,
    "project_name": None,
    "code_available": False,
    "target": {"domains": ["shop.dev"], "mode": "pasted"},
    "email": {"mode": "pasted", "domains": []},
}
ROUND_TRIPS += [
    (s.ScanOut, NETWORK_SCAN),
    (s.ScanOut, EMAIL_SCAN),
    (s.DiagnosticsOut, {**DIAGNOSTICS, "extra": {"dns": {"queries": 3}}}),
]


@pytest.mark.parametrize("model,example", ROUND_TRIPS, ids=[m.__name__ for m, _ in ROUND_TRIPS])
def test_examples_round_trip_exactly(model, example):
    assert model.model_validate(example).model_dump(mode="json") == example


def test_scan_create_defaults_ai_off_and_categories_empty():
    scan = s.ScanCreateIn.model_validate({"upload_id": "u" * 26, "mode": "full"})
    assert scan.categories == [] and scan.ai.triage is False and scan.ai.review is False


def test_scan_create_project_id_is_optional_and_bounded():
    base = {"upload_id": "u" * 26, "mode": "full"}
    assert s.ScanCreateIn.model_validate(base).project_id is None
    assert s.ScanCreateIn.model_validate({**base, "project_id": "p" * 64}).project_id == "p" * 64
    for bad in ("", "p" * 65):
        with pytest.raises(ValidationError):
            s.ScanCreateIn.model_validate({**base, "project_id": bad})


def test_scan_create_targeted_requires_known_categories():
    with pytest.raises(ValidationError, match="categories"):
        s.ScanCreateIn.model_validate({"upload_id": "u" * 26, "mode": "targeted"})
    with pytest.raises(ValidationError, match="unknown categor"):
        s.ScanCreateIn.model_validate(
            {"upload_id": "u" * 26, "mode": "targeted", "categories": ["injection", "meta"]}
        )
    with pytest.raises(ValidationError):
        s.ScanCreateIn.model_validate({"upload_id": "u" * 26, "mode": "network"})


def test_scan_create_full_mode_ignores_categories():
    scan = s.ScanCreateIn.model_validate(
        {"upload_id": "u" * 26, "mode": "full", "categories": ["ignored"]}
    )
    assert scan.categories == ["ignored"]


def test_settings_patch_distinguishes_omitted_from_null():
    assert s.SettingsPatch.model_validate({}).model_dump(exclude_unset=True) == {}
    patch = s.SettingsPatch.model_validate({"model_tag": None, "retention_hours": 48})
    assert patch.model_dump(exclude_unset=True) == {"model_tag": None, "retention_hours": 48}


@pytest.mark.parametrize(
    "body",
    [
        {"model_tag": " "},
        {"model_tag": "x" * 201},
        {"model_tag": "a\u202eb"},
        {"ai_server": "http://192.168.1.5:1234"},
        {"ai_time_budget_min": 0},
        {"ai_time_budget_min": 121},
        {"retention_hours": 0},
        {"retention_hours": 721},
        {"unknown_key": 1},
    ],
)
def test_settings_patch_rejects_bad_values(body):
    with pytest.raises(ValidationError):
        s.SettingsPatch.model_validate(body)


def test_settings_patch_accepts_any_model():
    for tag in ("qwen2.5-coder:7b", "llama3.2:3b", "org/dolphin-uncensored"):
        assert s.SettingsPatch.model_validate({"model_tag": tag}).model_tag == tag


def test_finding_patch_validates_status_and_note_length():
    assert s.FindingPatchIn.model_validate({"status": "dismissed"}).note is None
    assert s.FindingPatchIn.model_validate({"status": "fixed"}).status == "fixed"
    with pytest.raises(ValidationError):
        s.FindingPatchIn.model_validate({"status": "closed"})
    with pytest.raises(ValidationError):
        s.FindingPatchIn.model_validate({"status": "open", "note": "x" * 4001})


def test_constants_match_contract():
    assert s.SEVERITIES == ("critical", "high", "medium", "low", "info")
    assert s.FINDING_STATUSES == (
        "open",
        "confirmed",
        "fixed",
        "false_positive",
        "accepted_risk",
        "dismissed",
    )
    assert typing.get_args(s.FindingStatus) == s.FINDING_STATUSES
    assert len(s.REAL_CATEGORY_IDS) == 12 and "meta" not in s.REAL_CATEGORY_IDS


def test_health_status_is_ok_or_degraded():
    assert s.HealthOut.model_validate({**HEALTH, "status": "degraded"}).status == "degraded"
    with pytest.raises(ValidationError):
        s.HealthOut.model_validate({**HEALTH, "status": "fine"})


@pytest.mark.parametrize(
    "field", ["ai_force_cpu", "allow_dns_live", "ai_time_budget_min", "retention_hours"]
)
def test_settings_patch_rejects_explicit_null(field):
    with pytest.raises(ValidationError):
        s.SettingsPatch.model_validate({field: None})


def test_settings_patch_null_model_tag_is_valid_reset():
    patch = s.SettingsPatch.model_validate({"model_tag": None})
    assert patch.model_dump(exclude_unset=True) == {"model_tag": None}


def test_settings_patch_omitted_fields_stay_absent():
    patch = s.SettingsPatch.model_validate({"ai_force_cpu": True})
    assert patch.model_dump(exclude_unset=True) == {"ai_force_cpu": True}


@pytest.mark.parametrize("field", ["ai_time_budget_min", "retention_hours"])
@pytest.mark.parametrize("value", [True, False, "7", 7.5])
def test_settings_patch_int_fields_are_strict(field, value):
    with pytest.raises(ValidationError):
        s.SettingsPatch.model_validate({field: value})


@pytest.mark.parametrize("field", ["ai_time_budget_min", "retention_hours"])
def test_settings_patch_accepts_json_integers(field):
    patch = s.SettingsPatch.model_validate_json(json.dumps({field: 7}))
    assert patch.model_dump(exclude_unset=True) == {field: 7}


@pytest.mark.parametrize("field", ["ai_force_cpu", "allow_dns_live"])
@pytest.mark.parametrize("value", ["yes", "true", 1, 0])
def test_settings_patch_bool_fields_are_strict(field, value):
    with pytest.raises(ValidationError):
        s.SettingsPatch.model_validate({field: value})


@pytest.mark.parametrize("field", ["ai_force_cpu", "allow_dns_live"])
@pytest.mark.parametrize("value", [True, False])
def test_settings_patch_accepts_json_booleans(field, value):
    patch = s.SettingsPatch.model_validate_json(json.dumps({field: value}))
    assert patch.model_dump(exclude_unset=True) == {field: value}


@pytest.mark.parametrize("field", ["triage", "review"])
@pytest.mark.parametrize("value", ["yes", "true", 1, 0])
def test_ai_options_bools_are_strict(field, value):
    with pytest.raises(ValidationError):
        s.AiOptionsIn.model_validate({field: value})


@pytest.mark.parametrize("value", [True, False])
def test_ai_options_accepts_json_booleans(value):
    opts = s.AiOptionsIn.model_validate_json(json.dumps({"triage": value, "review": value}))
    assert opts.triage is value and opts.review is value


FINDING_EVENT = {
    "ts": "2026-10-29T12:00:00Z",
    "phase": "scan",
    "level": "info",
    "message": "SQL injection",
    "progress_pct": None,
    "type": "finding",
    "finding_id": 7,
    "title": "SQL injection",
    "severity": "high",
    "file": "db.py",
    "line": 3,
}


def test_finding_event_keeps_its_keys():
    assert s.ScanEventOut.model_validate(FINDING_EVENT).model_dump(mode="json") == FINDING_EVENT


def test_an_existing_event_row_still_round_trips_with_null_typed_fields():
    row = ScanEvent(
        scan_id="x",
        ts=datetime(2026, 10, 29, 12, tzinfo=UTC),
        phase="bandit",
        level="info",
        message="Bandit finished",
        progress_pct=80,
    )
    out = s.ScanEventOut.model_validate(event_to_out(row)).model_dump(mode="json")
    assert out == {
        "ts": "2026-10-29T12:00:00Z",
        "phase": "bandit",
        "level": "info",
        "message": "Bandit finished",
        "progress_pct": 80,
        "type": None,
        "finding_id": None,
        "title": None,
        "severity": None,
        "file": None,
        "line": None,
    }


@pytest.mark.parametrize("value", ["Ali\x85", "Ali ", "\x1fAli", "Ali\t"])
def test_settings_display_name_rejects_a_control_that_strip_would_remove(value):
    with pytest.raises(ValidationError):
        s.SettingsPatch.model_validate({"display_name": value})


def test_severity_change_serialises_its_from_key():
    change = s.AiSeverityChangeOut(from_="high", to="medium", reason="test fixture")
    assert change.model_dump() == {"from": "high", "to": "medium", "reason": "test fixture"}


def test_scanner_stats_keep_unknown_keys_for_m2():
    diag = {**DIAGNOSTICS["scanner"]["bandit"], "jobs": 2, "rules": {"default": 1073}}
    assert s.ScannerStatsOut.model_validate(diag).model_dump(mode="json") == diag


def test_ai_vocabularies_match_the_contract():
    assert typing.get_args(s.AiVerdict) == ("likely_real", "likely_false_positive", "unsure")
    assert typing.get_args(s.AiState) == (
        "queued",
        "running",
        "done",
        "skipped",
        "degraded",
        "cancelled",
    )
    assert typing.get_args(s.AiPhase) == ("ai_warmup", "ai_triage", "ai_review")
    assert typing.get_args(s.HookStatusOut) == ("ok", "failed", "cancelled", "skipped")


def test_a_finding_event_row_serialises_its_typed_fields():
    row = ScanEvent(
        scan_id="x",
        ts=datetime(2026, 10, 29, 12, tzinfo=UTC),
        phase="scan",
        level="info",
        message="SQL injection",
        progress_pct=None,
        type="finding",
        finding_id=7,
        severity="high",
        file="db.py",
        line=3,
    )
    assert s.ScanEventOut.model_validate(event_to_out(row)).model_dump(mode="json") == FINDING_EVENT


def test_scan_out_routes_defaults_to_null():
    assert s.ScanOut.model_fields["routes"].default is None


def test_routes_summary_defaults():
    assert s.RoutesSummaryOut(status="ran").model_dump() == {
        "status": "ran",
        "reason": None,
        "total": 0,
        "apps": 0,
        "by_framework": {},
        "auth": {},
        "unprotected_mutating": 0,
        "sensitive_unlimited": 0,
        "unsupported": [],
        "truncated": False,
    }


ROUTES_SUMMARY = {
    "status": "partial",
    "reason": "framework_unsupported",
    "total": 49,
    "apps": 5,
    "by_framework": {"django": 8, "express": 17, "fastapi": 9, "flask": 13, "nextjs": 2},
    "auth": {"explicit": 0, "heuristic": 3, "global": 0, "edge": 0, "none": 46, "unknown": 0},
    "unprotected_mutating": 20,
    "sensitive_unlimited": 6,
    "unsupported": ["Sinatra", "Go net/http", "Spring", "PHP"],
    "truncated": False,
}


def test_scan_out_with_a_routes_summary_round_trips():
    example = {**SCAN, "routes": ROUTES_SUMMARY}
    assert s.ScanOut.model_validate(example).model_dump(mode="json") == example
