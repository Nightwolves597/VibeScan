import pytest
from sqlalchemy import delete, func, select

from app.db.models import Finding, Scan, ScanEvent, ScanFile, Upload
from app.db.session import (
    SCHEMA_HINT,
    SCHEMA_VERSION,
    SchemaMismatch,
    SessionFactory,
    init_db,
    make_engine,
)


def pragma(engine, name: str):
    with engine.connect() as conn:
        return conn.exec_driver_sql(f"PRAGMA {name}").scalar_one()


def test_make_engine_sets_pragmas(tmp_path):
    engine = make_engine(tmp_path / "t.db")
    try:
        assert pragma(engine, "journal_mode") == "wal"
        assert pragma(engine, "foreign_keys") == 1
        assert pragma(engine, "synchronous") == 1  # NORMAL
    finally:
        engine.dispose()


def test_init_db_stamps_user_version_and_is_idempotent(tmp_path):
    engine = make_engine(tmp_path / "t.db")
    try:
        assert SCHEMA_VERSION == 4
        init_db(engine)
        assert pragma(engine, "user_version") == SCHEMA_VERSION
        init_db(engine)  # second start-up on the same file: same version, no error
        assert pragma(engine, "user_version") == SCHEMA_VERSION
        factory = SessionFactory(engine)
        assert factory.kw["expire_on_commit"] is False
    finally:
        engine.dispose()


def test_init_db_raises_schema_mismatch_for_other_versions(tmp_path):
    engine = make_engine(tmp_path / "t.db")
    try:
        init_db(engine)
        with engine.begin() as conn:
            conn.exec_driver_sql("PRAGMA user_version = 99")
        with pytest.raises(SchemaMismatch) as excinfo:
            init_db(engine)
        assert excinfo.value.found == 99 and excinfo.value.expected == SCHEMA_VERSION
        assert "99" in str(excinfo.value)
        assert SCHEMA_HINT == "Delete data/vibescan.db (it is a cache) and rescan"
    finally:
        engine.dispose()


def test_db_path_with_spaces_and_unicode(tmp_path):
    db_dir = tmp_path / "Ümer Waheed#1" / "data"
    db_dir.mkdir(parents=True)
    engine = make_engine(db_dir / "vibescan.db")
    try:
        init_db(engine)
        with SessionFactory(engine)() as s:
            s.add(Scan(id="a" * 26, mode="full"))
            s.commit()
        assert (db_dir / "vibescan.db").is_file()
        with SessionFactory(engine)() as s:
            assert s.get(Scan, "a" * 26) is not None
    finally:
        engine.dispose()


def test_foreign_keys_cascade_and_set_null(tmp_path):
    engine = make_engine(tmp_path / "t.db")
    factory = SessionFactory(engine)
    try:
        init_db(engine)
        with factory() as s:
            s.add(
                Upload(
                    id="u" * 26,
                    display_name="x.zip",
                    size_bytes=1,
                    sha256="0" * 64,
                    kind="zip",
                    status="accepted",
                )
            )
            s.flush()  # no relationship(): flush parents explicitly so FK order is respected
            s.add(Scan(id="s" * 26, upload_id="u" * 26, mode="full"))
            s.flush()
            s.add(
                Finding(
                    scan_id="s" * 26,
                    fingerprint="f",
                    category="dos",
                    title="t",
                    severity="low",
                    confidence="low",
                    source_tool="bandit",
                    rule_id="B113",
                )
            )
            s.add(ScanEvent(scan_id="s" * 26, phase="queued", message="queued"))
            s.commit()
        with factory() as s:
            s.delete(s.get(Upload, "u" * 26))
            s.commit()
            assert s.get(Scan, "s" * 26).upload_id is None
            s.delete(s.get(Scan, "s" * 26))
            s.commit()
            assert s.scalars(select(Finding)).all() == []
            assert s.scalars(select(ScanEvent)).all() == []
    finally:
        engine.dispose()


def test_deleting_scan_cascades_to_children(tmp_path):
    engine = make_engine(tmp_path / "t.db")
    factory = SessionFactory(engine)
    try:
        init_db(engine)
        sid = "c" * 26
        with factory() as s:
            s.add(Scan(id=sid, mode="full"))
            s.flush()  # no relationship(): flush the parent first so FK order is respected
            s.add(ScanFile(scan_id=sid, rel_path="a.py", size_bytes=1, line_count=1))
            s.add(
                Finding(
                    scan_id=sid,
                    fingerprint="f",
                    category="dos",
                    title="t",
                    severity="low",
                    confidence="low",
                    source_tool="bandit",
                    rule_id="B113",
                )
            )
            s.add(ScanEvent(scan_id=sid, phase="queued", message="queued"))
            s.commit()
        with factory() as s:
            for model in (ScanFile, Finding, ScanEvent):
                assert s.scalar(select(func.count()).select_from(model)) == 1
        with factory() as s:
            s.execute(delete(Scan).where(Scan.id == sid))
            s.commit()
        with factory() as s:
            assert s.scalar(select(func.count()).select_from(Scan)) == 0
            for model in (ScanFile, Finding, ScanEvent):
                assert s.scalar(select(func.count()).select_from(model)) == 0
    finally:
        engine.dispose()


def test_deleting_upload_nulls_scan_upload_id(tmp_path):
    engine = make_engine(tmp_path / "t.db")
    factory = SessionFactory(engine)
    try:
        init_db(engine)
        uid, sid = "d" * 26, "e" * 26
        with factory() as s:
            s.add(
                Upload(
                    id=uid,
                    display_name="x.zip",
                    size_bytes=1,
                    sha256="0" * 64,
                    kind="zip",
                    status="accepted",
                )
            )
            s.flush()  # no relationship(): flush the parent first so FK order is respected
            s.add(Scan(id=sid, upload_id=uid, mode="full"))
            s.commit()
        with factory() as s:
            s.execute(delete(Upload).where(Upload.id == uid))
            s.commit()
        with factory() as s:
            scan = s.get(Scan, sid)
            assert scan is not None
            assert scan.upload_id is None
            assert s.get(Upload, uid) is None
    finally:
        engine.dispose()
