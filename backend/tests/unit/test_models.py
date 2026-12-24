import json
from datetime import UTC, datetime, timedelta, timezone

import pytest
from sqlalchemy import create_engine, delete, inspect, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.db.models import (
    AI_OPTIONS_OFF,
    AiCall,
    AiRun,
    Attestation,
    Base,
    Finding,
    FindingAi,
    Scan,
    ScanEvent,
    ScanFile,
    Setting,
    Upload,
    utcnow,
)
from app.db.session import SessionFactory, init_db, make_engine

WHEN = datetime(2026, 10, 16, 12, 0, 0, tzinfo=UTC)


@pytest.fixture
def engine():
    eng = create_engine("sqlite://")
    Base.metadata.create_all(eng)
    yield eng
    eng.dispose()


def test_tables_and_indexes_match_contract(engine):
    insp = inspect(engine)
    assert set(insp.get_table_names()) == {
        "settings",
        "uploads",
        "scans",
        "scan_files",
        "findings",
        "scan_events",
        "projects",
        "project_aliases",
        "ai_runs",
        "finding_ai",
        "ai_calls",
        "attestations",
    }
    index_names = {ix["name"] for ix in insp.get_indexes("findings")}
    assert {"ix_findings_scan_sev", "ix_findings_scan_cat"} <= index_names
    uniques = insp.get_unique_constraints("findings")
    assert any(sorted(u["column_names"]) == ["fingerprint", "scan_id"] for u in uniques)
    finding_columns = {c["name"] for c in insp.get_columns("findings")}
    assert finding_columns == {
        "id",
        "scan_id",
        "fingerprint",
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
        "context_json",
        "evidence_json",
        "remediation",
        "source_tool",
        "rule_id",
        "ai_verdict",
        "ai_json",
        "grounded",
        "status",
        "note",
        "created_at",
        "status_changed_at",
        "resolved_at",
    }
    scan_columns = {c["name"] for c in insp.get_columns("scans")}
    assert scan_columns == {
        "id",
        "upload_id",
        "mode",
        "categories_json",
        "status",
        "phase",
        "progress_pct",
        "workspace_path",
        "model_tag",
        "capabilities_json",
        "routes_json",
        "ai_stats_json",
        "network_json",
        "summary_json",
        "error_text",
        "created_at",
        "started_at",
        "finished_at",
        "project_id",
        "diagnostics_json",
        "ai_options_json",
        "kind",
        "target_json",
    }
    assert "ix_scans_kind_created" in {ix["name"] for ix in insp.get_indexes("scans")}
    assert {c["name"] for c in insp.get_columns("attestations")} == {
        "id",
        "scan_id",
        "kind",
        "target",
        "owned",
        "retyped",
        "confirmed_public",
        "text_version",
        "created_at",
    }
    assert {ix["name"] for ix in insp.get_indexes("attestations")} == {
        "ix_attestations_kind_target"
    }
    assert any(
        u["name"] == "uq_attestations_scan" and u["column_names"] == ["scan_id"]
        for u in insp.get_unique_constraints("attestations")
    )
    assert {c["name"] for c in insp.get_columns("scan_events")} == {
        "id",
        "scan_id",
        "ts",
        "phase",
        "level",
        "message",
        "progress_pct",
        "type",
        "finding_id",
        "severity",
        "file",
        "line",
    }
    assert "ix_scan_events_scan_type_id" in {ix["name"] for ix in insp.get_indexes("scan_events")}
    assert {ix["name"] for ix in insp.get_indexes("ai_calls")} == {
        "ix_ai_calls_run",
        "ix_ai_calls_scan",
    }


def test_round_trip_all_models_with_utc_datetimes(engine):
    with Session(engine) as s:
        s.add(Setting(key="model_tag", value_json=json.dumps("qwen2.5-coder:7b"), updated_at=WHEN))
        s.add(
            Upload(
                id="u" * 26,
                display_name="flask-vibe.zip",
                size_bytes=10,
                sha256="ab" * 32,
                kind="zip",
                status="accepted",
                reject_reason=None,
                entry_count=3,
                declared_bytes=99,
                skipped_json="[]",
                stored_path="/tmp/x.zip",
                created_at=WHEN,
            )
        )
        s.add(
            Scan(
                id="s" * 26,
                upload_id="u" * 26,
                mode="full",
                categories_json="[]",
                status="queued",
                phase="queued",
                progress_pct=0,
                workspace_path=None,
                model_tag=None,
                capabilities_json="{}",
                routes_json="[]",
                ai_stats_json="{}",
                network_json="{}",
                summary_json="{}",
                error_text=None,
                created_at=WHEN,
                started_at=None,
                finished_at=None,
            )
        )
        s.add(
            ScanFile(
                scan_id="s" * 26,
                rel_path="app.py",
                language="python",
                framework_hints='["flask"]',
                size_bytes=120,
                line_count=9,
                skipped_reason=None,
            )
        )
        s.add(
            Finding(
                scan_id="s" * 26,
                fingerprint="f1",
                category="injection",
                title="SQLi",
                severity="high",
                severity_static="high",
                severity_ai=None,
                confidence="medium",
                cwe="CWE-89",
                owasp="A03:2021",
                file="app.py",
                line_start=4,
                line_end=4,
                snippet="cur.execute(q)",
                context_json="[]",
                evidence_json="{}",
                remediation="Use parameters",
                source_tool="bandit",
                rule_id="B608",
                ai_verdict=None,
                ai_json=None,
                grounded=None,
                status="open",
                note=None,
                created_at=WHEN,
            )
        )
        s.add(
            ScanEvent(
                scan_id="s" * 26,
                ts=WHEN,
                phase="queued",
                level="info",
                message="Queued",
                progress_pct=0,
            )
        )
        s.commit()

    with Session(engine) as s:
        upload = s.get(Upload, "u" * 26)
        scan = s.get(Scan, "s" * 26)
        finding = s.scalars(select(Finding)).one()
        event = s.scalars(select(ScanEvent)).one()
        assert upload.created_at == WHEN and upload.created_at.tzinfo is UTC
        assert scan.started_at is None and scan.upload_id == upload.id
        assert finding.cwe == "CWE-89" and finding.grounded is None
        assert event.ts == WHEN
        assert s.get(Setting, "model_tag").value_json == '"qwen2.5-coder:7b"'
        assert s.scalars(select(ScanFile)).one().framework_hints == '["flask"]'


def test_non_utc_datetime_is_normalised_to_utc(engine):
    local = datetime(2026, 10, 16, 17, 0, tzinfo=timezone(timedelta(hours=5)))
    with Session(engine) as s:
        s.add(Setting(key="k", value_json="1", updated_at=local))
        s.commit()
    with Session(engine) as s:
        assert s.get(Setting, "k").updated_at == datetime(2026, 10, 16, 12, 0, tzinfo=UTC)


def test_defaults_fill_status_json_columns_and_timestamps(engine):
    with Session(engine) as s:
        s.add(Scan(id="d" * 26, mode="full"))
        s.add(ScanEvent(scan_id="d" * 26, phase="queued", message="Queued"))
        s.commit()
    with Session(engine) as s:
        scan = s.get(Scan, "d" * 26)
        assert (scan.status, scan.phase, scan.progress_pct) == ("queued", "queued", 0)
        assert (scan.categories_json, scan.routes_json) == ("[]", "[]")
        assert (scan.capabilities_json, scan.summary_json) == ("{}", "{}")
        assert scan.created_at.tzinfo is UTC
        assert abs((utcnow() - scan.created_at).total_seconds()) < 60
        event = s.scalars(select(ScanEvent)).one()
        assert event.level == "info" and event.progress_pct is None
        assert abs((utcnow() - event.ts).total_seconds()) < 60


def test_duplicate_fingerprint_per_scan_is_rejected(engine):
    with Session(engine) as s:
        s.add(Scan(id="e" * 26, mode="full"))
        s.commit()
    kwargs = {
        "scan_id": "e" * 26,
        "fingerprint": "same",
        "category": "jwt",
        "title": "t",
        "severity": "low",
        "confidence": "low",
        "source_tool": "bandit",
        "rule_id": "B105",
    }
    with Session(engine) as s:
        s.add(Finding(**kwargs))
        s.commit()
        assert s.scalars(select(Finding)).one().status == "open"
        s.add(Finding(**kwargs))
        with pytest.raises(IntegrityError):
            s.commit()


def test_ai_rows_default_and_cascade_with_their_scan(tmp_path):
    engine = make_engine(tmp_path / "ai.db")
    init_db(engine)
    sf = SessionFactory(engine)
    with sf() as s:
        s.add(Scan(id="s1", mode="full"))
        s.flush()
        f = Finding(
            scan_id="s1",
            fingerprint="fp",
            category="injection",
            title="SQL",
            severity="high",
            confidence="high",
            source_tool="bandit",
            rule_id="B608",
        )
        run = AiRun(scan_id="s1", trigger="scan", status="running", budget_s=600)
        s.add_all([f, run])
        s.flush()
        s.add(
            FindingAi(
                finding_id=f.id,
                scan_id="s1",
                run_id=run.id,
                grounding="grounded",
                model="qwen2.5-coder:1.5b",
                model_digest="sha256:ab",
            )
        )
        s.add(
            AiCall(
                run_id=run.id,
                scan_id="s1",
                kind="triage",
                prompt_text="p",
                response_text="r",
                outcome="ok",
            )
        )
        s.commit()
        got = s.get(AiRun, run.id)
        assert (got.force, got.used_s, got.calls_ok, got.counts_json, got.requested_json) == (
            False,
            0.0,
            0,
            "{}",
            "{}",
        )
        assert got.created_at.tzinfo is not None
        assert s.get(Scan, "s1").ai_options_json == AI_OPTIONS_OFF
        s.execute(delete(AiRun))  # SET NULL on finding_ai.run_id, CASCADE on ai_calls
        s.commit()
        assert s.get(FindingAi, f.id).run_id is None and s.scalars(select(AiCall)).all() == []
        s.execute(delete(Scan).where(Scan.id == "s1"))
        s.commit()
        assert s.scalars(select(FindingAi)).all() == [] and s.scalars(select(Finding)).all() == []
    engine.dispose()


def test_scan_kind_defaults_to_code_and_rejects_unknown_values(tmp_path):
    engine = make_engine(tmp_path / "m.db")
    init_db(engine)
    with SessionFactory(engine)() as s:
        s.add(Scan(id="s1", mode="full"))
        s.add(Scan(id="s2", mode="network", kind="network", target_json='{"label": "nas.local"}'))
        s.commit()
        assert s.get(Scan, "s1").kind == "code" and s.get(Scan, "s1").target_json == "{}"
        assert s.get(Scan, "s2").kind == "network"
    with pytest.raises(ValueError, match="unknown scan kind 'bogus'"):
        Scan(id="s3", mode="full", kind="bogus")
    engine.dispose()


def test_attestation_is_one_row_per_scan_and_goes_with_its_scan(tmp_path):
    engine = make_engine(tmp_path / "m.db")
    init_db(engine)
    sf = SessionFactory(engine)
    with sf() as s:
        s.add(Scan(id="s1", mode="email", kind="email"))
        s.flush()
        s.add(
            Attestation(
                scan_id="s1",
                kind="email",
                target="shop.dev",
                owned=True,
                retyped=None,
                confirmed_public=None,
                text_version="email-v1",
            )
        )
        s.commit()
    with sf() as s, pytest.raises(IntegrityError):
        s.add(
            Attestation(
                scan_id="s1",
                kind="email",
                target="shop.dev",
                owned=True,
                retyped=None,
                confirmed_public=None,
                text_version="email-v1",
            )
        )
        s.commit()
    with sf() as s:
        s.execute(delete(Scan).where(Scan.id == "s1"))  # foreign_keys=ON: CASCADE
        s.commit()
        assert s.scalars(select(Attestation)).all() == []
    engine.dispose()
