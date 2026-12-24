import json
import sqlite3
from datetime import UTC, datetime
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from app.db.migrations import MIGRATABLE_FROM, migrate
from app.db.models import Finding, Project, Scan, ScanEvent
from app.db.session import SCHEMA_VERSION, SchemaMismatch, SessionFactory, init_db, make_engine
from app.main import create_app
from tests.helpers import stamp_schema_version

V1_SQL = Path(__file__).parents[1] / "fixtures" / "db" / "schema_v1.sql"
V2_SQL = Path(__file__).parents[1] / "fixtures" / "db" / "schema_v2.sql"
V3_SQL = Path(__file__).parents[1] / "fixtures" / "db" / "schema_v3.sql"
T = "2026-10-2{} 10:00:00.000000"  # SQLAlchemy's SQLite DATETIME text format


def make_v1_db(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path)
    conn.executescript(V1_SQL.read_text(encoding="utf-8"))
    up = "INSERT INTO uploads VALUES (?, ?, 10, ?, 'zip', 'accepted', NULL, 1, 1, '[]', NULL, ?)"
    conn.execute(up, ("u1", "flask-vibe (1).zip", "0" * 64, T.format(0)))
    conn.execute(up, ("u2", "Flask-Vibe.ZIP", "0" * 64, T.format(1)))
    conn.execute(up, ("u3", "shop.tar.gz", "0" * 64, T.format(2)))
    sc = (
        "INSERT INTO scans VALUES (?, ?, 'full', '[]', 'done', 'done', 100, NULL, NULL, '{}',"
        " '[]', '{}', '{}', '{}', NULL, ?, NULL, ?)"
    )
    conn.execute(sc, ("s1", "u1", T.format(0), T.format(0)))
    conn.execute(sc, ("s2", "u2", T.format(1), T.format(1)))
    conn.execute(sc, ("s3", "u3", T.format(2), T.format(2)))
    conn.execute(sc, ("s4", None, T.format(3), T.format(3)))  # its upload row is gone
    conn.execute(
        "INSERT INTO findings (scan_id, fingerprint, category, title, severity, confidence,"
        " snippet, context_json, evidence_json, remediation, source_tool, rule_id, status,"
        " created_at) VALUES ('s1', 'fp1', 'injection', 'SQL', 'high', 'high', '', '[]', '{}',"
        " '', 'bandit', 'B608', 'dismissed', ?)",
        (T.format(0),),
    )
    conn.execute("PRAGMA user_version = 1")
    conn.commit()
    conn.close()


def _shape(engine) -> dict:
    """Columns (name, type, notnull, default, pk), indexes with their columns, FKs with actions."""
    with engine.connect() as c:
        q = c.exec_driver_sql
        tables = [
            r[0] for r in q("select name from sqlite_master where type='table' order by name")
        ]
        return {
            t: (
                sorted(tuple(r[1:6]) for r in q(f"PRAGMA table_info({t})")),
                sorted(
                    (r[1], tuple(i[2] for i in q(f"PRAGMA index_info('{r[1]}')")))
                    for r in q(f"PRAGMA index_list({t})")
                ),
                sorted(tuple(r[2:7]) for r in q(f"PRAGMA foreign_key_list({t})")),
            )
            for t in tables
        }


def make_v2_db(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path)
    conn.executescript(V2_SQL.read_text(encoding="utf-8"))
    conn.execute(
        "INSERT INTO projects (id, name, created_at) VALUES ('p1', 'shop', ?)", (T.format(0),)
    )
    conn.execute(
        "INSERT INTO uploads (id, display_name, size_bytes, sha256, kind, status, entry_count,"
        " declared_bytes, skipped_json, created_at) VALUES ('u1', 'shop.zip', 10, ?, 'zip',"
        " 'accepted', 1, 1, '[]', ?)",
        ("0" * 64, T.format(0)),
    )
    conn.execute(
        "INSERT INTO scans (id, upload_id, mode, categories_json, status, phase, progress_pct,"
        " capabilities_json, routes_json, ai_stats_json, network_json, summary_json, created_at,"
        " project_id) VALUES ('s1', 'u1', 'full', '[]', 'done', 'done', 100, '{}', '[]', '{}',"
        " '{}', '{\"total\": 1}', ?, 'p1')",
        (T.format(0),),
    )
    conn.execute(
        "INSERT INTO findings (scan_id, fingerprint, category, title, severity, confidence,"
        " snippet, context_json, evidence_json, remediation, source_tool, rule_id, status,"
        " created_at) VALUES ('s1', 'fp1', 'injection', 'SQL', 'high', 'high', '', '[]', '{}',"
        " '', 'bandit', 'B608', 'dismissed', ?)",
        (T.format(0),),
    )
    conn.execute(
        "INSERT INTO scan_events (scan_id, ts, phase, level, message, progress_pct)"
        " VALUES ('s1', ?, 'done', 'info', 'Scan complete', 100)",
        (T.format(0),),
    )
    conn.execute("PRAGMA user_version = 2")
    conn.commit()
    conn.close()


def make_v3_db(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path)
    conn.executescript(V3_SQL.read_text(encoding="utf-8"))
    conn.execute(
        "INSERT INTO projects (id, name, created_at) VALUES ('p1', 'shop', ?)", (T.format(0),)
    )
    conn.execute(
        "INSERT INTO uploads (id, display_name, size_bytes, sha256, kind, status, entry_count,"
        " declared_bytes, skipped_json, created_at) VALUES ('u1', 'shop.zip', 10, ?, 'zip',"
        " 'accepted', 1, 1, '[]', ?)",
        ("0" * 64, T.format(0)),
    )
    conn.execute(
        "INSERT INTO scans (id, upload_id, mode, categories_json, status, phase, progress_pct,"
        " capabilities_json, routes_json, ai_stats_json, network_json, summary_json, created_at,"
        " project_id, diagnostics_json, ai_options_json) VALUES ('s1', 'u1', 'full', '[]', 'done',"
        " 'done', 100, '{}', '[]', '{}', '{}', '{\"total\": 1}', ?, 'p1', '{\"hooks\": {}}',"
        ' \'{"triage": true, "review": false}\')',
        (T.format(0),),
    )
    conn.execute("PRAGMA user_version = 3")
    conn.commit()
    conn.close()


@pytest.fixture
def v1(tmp_path):
    path = tmp_path / "v1.db"
    make_v1_db(path)
    engine = make_engine(path)
    yield engine
    engine.dispose()


@pytest.fixture
def v2(tmp_path):
    path = tmp_path / "v2.db"
    make_v2_db(path)
    engine = make_engine(path)
    yield engine
    engine.dispose()


@pytest.fixture
def v3(tmp_path):
    path = tmp_path / "v3.db"
    make_v3_db(path)
    engine = make_engine(path)
    yield engine
    engine.dispose()


@pytest.fixture
def fresh(tmp_path):
    engine = make_engine(tmp_path / "fresh.db")
    init_db(engine)
    yield engine
    engine.dispose()


def test_fresh_db_is_created_at_v4(fresh):
    with fresh.connect() as c:
        assert c.exec_driver_sql("PRAGMA user_version").scalar_one() == SCHEMA_VERSION == 4
    assert {"projects", "project_aliases", "ai_runs", "finding_ai", "ai_calls"} <= set(
        _shape(fresh)
    )
    assert "attestations" in _shape(fresh)


def test_v1_db_migrates_with_rows_preserved_and_projects_backfilled(v1):
    init_db(v1)
    with v1.connect() as c:
        assert c.exec_driver_sql("PRAGMA user_version").scalar_one() == 4
    sf = SessionFactory(v1)
    with sf() as s:
        scans = {x.id: x for x in s.scalars(select(Scan))}
        projects = {p.id: p for p in s.scalars(select(Project))}
        finding = s.scalars(select(Finding)).one()
    assert set(scans) == {"s1", "s2", "s3", "s4"} and all(x.project_id for x in scans.values())
    assert scans["s1"].project_id == scans["s2"].project_id != scans["s3"].project_id
    by_id = {pid: p.name for pid, p in projects.items()}
    assert by_id[scans["s1"].project_id] == "Flask-Vibe"  # stripped name of the newest scan
    assert by_id[scans["s3"].project_id] == "shop"
    assert projects[scans["s1"].project_id].created_at == datetime(2026, 10, 20, 10, tzinfo=UTC)
    assert finding.status == "dismissed"
    assert finding.status_changed_at is None and finding.resolved_at is None


def test_migration_puts_scans_without_an_upload_in_untitled(v1):
    init_db(v1)
    with SessionFactory(v1)() as s:
        s4 = s.get(Scan, "s4")
        assert s.get(Project, s4.project_id).name == "untitled"


def test_v1_db_migrates_to_v4_and_equals_fresh(v1, fresh):
    init_db(v1)
    with v1.connect() as c:
        assert c.exec_driver_sql("PRAGMA user_version").scalar_one() == 4
    assert _shape(v1) == _shape(fresh)


def test_v2_db_migrates_to_v4_and_equals_fresh(v2, fresh):
    init_db(v2)
    with v2.connect() as c:
        assert c.exec_driver_sql("PRAGMA user_version").scalar_one() == 4
    assert _shape(v2) == _shape(fresh)


def test_v2_rows_survive_with_v3_defaults(v2):
    init_db(v2)
    with SessionFactory(v2)() as s:
        scan = s.get(Scan, "s1")
        assert scan.diagnostics_json == "{}"
        assert json.loads(scan.ai_options_json) == {"triage": False, "review": False}
        assert json.loads(scan.summary_json) == {"total": 1} and scan.project_id == "p1"
        event = s.scalars(select(ScanEvent)).one()
        assert (event.type, event.finding_id, event.severity, event.file, event.line) == (None,) * 5
        assert s.scalars(select(Finding)).one().status == "dismissed"


def test_v2_to_v3_is_resumable_after_a_partial_run(v2, fresh):
    with v2.begin() as c:  # a crash after two statements, before the version bump
        c.exec_driver_sql("ALTER TABLE scan_events ADD COLUMN type VARCHAR")
        c.exec_driver_sql(
            "ALTER TABLE scans ADD COLUMN diagnostics_json VARCHAR DEFAULT '{}' NOT NULL"
        )
    init_db(v2)
    assert _shape(v2) == _shape(fresh)


def test_migrate_from_2_twice_is_a_noop(v2, fresh):
    init_db(v2)
    with v2.begin() as c:
        migrate(c, 2)
    assert _shape(v2) == _shape(fresh)


def test_migration_is_resumable_after_a_partial_run(v1):
    with v1.begin() as c:  # a crash after the first two statements, before the version bump
        c.exec_driver_sql("ALTER TABLE findings ADD COLUMN status_changed_at DATETIME")
        c.exec_driver_sql("ALTER TABLE findings ADD COLUMN resolved_at DATETIME")
    init_db(v1)
    with v1.connect() as c:
        assert c.exec_driver_sql("PRAGMA user_version").scalar_one() == 4
    with SessionFactory(v1)() as s:
        assert len(s.scalars(select(Project)).all()) == 3


def test_resume_attaches_a_non_idempotent_name_to_its_existing_project(v1):
    up = "INSERT INTO uploads VALUES (?, ?, 10, ?, 'zip', 'accepted', NULL, 1, 1, '[]', NULL, ?)"
    sc = (
        "INSERT INTO scans VALUES (?, ?, 'full', '[]', 'done', 'done', 100, NULL, NULL, '{}',"
        " '[]', '{}', '{}', '{}', NULL, ?, NULL, ?)"
    )
    with v1.begin() as c:
        c.exec_driver_sql(up, ("u9", "Shop - Copy (2).zip", "0" * 64, T.format(4)))
        c.exec_driver_sql(sc, ("s9", "u9", T.format(4), T.format(4)))
        # A project left by an earlier run (stored as the stripped name), before the version bump.
        c.exec_driver_sql(
            'CREATE TABLE projects (id VARCHAR NOT NULL, name VARCHAR COLLATE "NOCASE" NOT NULL,'
            " created_at DATETIME NOT NULL, PRIMARY KEY (id), UNIQUE (name))"
        )
        c.exec_driver_sql(
            "INSERT INTO projects VALUES ('p-shop-copy', 'Shop - Copy', ?)", (T.format(4),)
        )
    init_db(v1)
    with SessionFactory(v1)() as s:
        assert s.get(Scan, "s9").project_id == "p-shop-copy"
        assert len(s.scalars(select(Project).where(Project.name.like("Shop%"))).all()) == 1


def test_migrate_twice_is_a_noop(v1):
    init_db(v1)
    with v1.begin() as c:
        migrate(c, 1)
    with SessionFactory(v1)() as s:
        assert len(s.scalars(select(Project)).all()) == 3


def test_migrate_rejects_unknown_versions(v1):
    assert MIGRATABLE_FROM == (1, 2, 3)
    with v1.begin() as c, pytest.raises(ValueError):
        migrate(c, 7)


def test_v3_db_migrates_to_v4_and_equals_fresh(v3, fresh):
    init_db(v3)
    with v3.connect() as c:
        assert c.exec_driver_sql("PRAGMA user_version").scalar_one() == 4
    assert _shape(v3) == _shape(fresh)


def test_v3_rows_survive_with_v4_defaults(v3):
    init_db(v3)
    with SessionFactory(v3)() as s:
        scan = s.get(Scan, "s1")
        assert (scan.kind, scan.target_json) == ("code", "{}")
        assert json.loads(scan.diagnostics_json) == {"hooks": {}}
        assert json.loads(scan.ai_options_json) == {"triage": True, "review": False}
        assert scan.routes_json == "[]" and scan.network_json == "{}"


def test_v3_to_v4_is_resumable_after_a_partial_run(v3, fresh):
    with v3.begin() as c:  # a crash after the first ALTER, before the version bump
        c.exec_driver_sql("ALTER TABLE scans ADD COLUMN kind VARCHAR DEFAULT 'code' NOT NULL")
    init_db(v3)
    assert _shape(v3) == _shape(fresh)


def test_migrate_from_3_twice_is_a_noop(v3, fresh):
    init_db(v3)
    with v3.begin() as c:
        migrate(c, 3)
    assert _shape(v3) == _shape(fresh)


def test_v5_db_hard_fails_with_the_existing_message(tmp_path):
    stamp_schema_version(tmp_path / "v5.db", 5)
    engine = make_engine(tmp_path / "v5.db")
    with pytest.raises(SchemaMismatch) as excinfo:
        init_db(engine)
    assert str(excinfo.value) == "Database schema version 5 does not match this VibeScan build (4)"
    engine.dispose()


def test_project_names_are_unique_case_insensitively(v1):
    init_db(v1)
    with SessionFactory(v1)() as s:
        s.add(Project(id="p-dup", name="SHOP"))
        with pytest.raises(IntegrityError):
            s.commit()


def test_app_starts_on_a_v1_file_and_serves_its_scans(settings):
    make_v1_db(settings.db_path)
    app = create_app(settings)
    with TestClient(app, base_url="http://127.0.0.1", headers={"X-VibeScan": "1"}) as c:
        assert c.get("/api/health").json()["schema_ok"] is True
        assert {i["id"] for i in c.get("/api/scans").json()["items"]} == {"s1", "s2", "s3", "s4"}


def test_app_starts_on_a_v2_file_and_serves_its_scans(settings):
    make_v2_db(settings.db_path)
    with TestClient(
        create_app(settings), base_url="http://127.0.0.1", headers={"X-VibeScan": "1"}
    ) as c:
        assert c.get("/api/health").json()["schema_ok"] is True
        assert [i["id"] for i in c.get("/api/scans").json()["items"]] == ["s1"]
        assert c.get("/api/scans/s1").json()["events"][0]["type"] is None


def test_app_starts_on_a_v3_file_and_serves_its_scans(settings):
    make_v3_db(settings.db_path)
    with TestClient(
        create_app(settings), base_url="http://127.0.0.1", headers={"X-VibeScan": "1"}
    ) as c:
        assert c.get("/api/health").json()["schema_ok"] is True
        assert [i["id"] for i in c.get("/api/scans").json()["items"]] == ["s1"]
