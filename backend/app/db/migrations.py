"""Forward migrations for the SQLite file. Each step is idempotent and the version is written last.

pysqlite does not wrap DDL in the surrounding transaction, so a crash can leave a half-applied
step; every statement therefore checks before acting and a re-run finishes the job.
"""

from sqlalchemy.engine import Connection

from app.ids import new_id
from app.projects.keys import name_key, project_display_name, project_key

MIGRATABLE_FROM: tuple[int, ...] = (1, 2, 3)
TARGET_VERSION = 4


def migrate(conn: Connection, from_version: int) -> None:
    if from_version not in MIGRATABLE_FROM:
        raise ValueError(f"cannot migrate a version-{from_version} database")
    if from_version == 1:
        _v1_to_v2(conn)
    if from_version <= 2:
        _v2_to_v3(conn)
    _v3_to_v4(conn)
    conn.exec_driver_sql(f"PRAGMA user_version = {TARGET_VERSION}")


def _has_column(conn: Connection, table: str, column: str) -> bool:
    rows = conn.exec_driver_sql(f"PRAGMA table_info({table})").all()
    return any(row[1] == column for row in rows)


def _v1_to_v2(conn: Connection) -> None:
    if not _has_column(conn, "findings", "status_changed_at"):
        conn.exec_driver_sql("ALTER TABLE findings ADD COLUMN status_changed_at DATETIME")
    if not _has_column(conn, "findings", "resolved_at"):
        conn.exec_driver_sql("ALTER TABLE findings ADD COLUMN resolved_at DATETIME")
    conn.exec_driver_sql(
        "CREATE TABLE IF NOT EXISTS projects ("
        'id VARCHAR NOT NULL, name VARCHAR COLLATE "NOCASE" NOT NULL, '
        "created_at DATETIME NOT NULL, PRIMARY KEY (id), UNIQUE (name))"
    )
    conn.exec_driver_sql(
        "CREATE TABLE IF NOT EXISTS project_aliases ("
        'alias_name VARCHAR COLLATE "NOCASE" NOT NULL, project_id VARCHAR NOT NULL, '
        "PRIMARY KEY (alias_name), FOREIGN KEY(project_id) REFERENCES projects (id))"
    )
    if not _has_column(conn, "scans", "project_id"):
        conn.exec_driver_sql(
            "ALTER TABLE scans ADD COLUMN project_id VARCHAR REFERENCES projects (id)"
        )
    conn.exec_driver_sql("CREATE INDEX IF NOT EXISTS ix_scans_project_id ON scans (project_id)")
    _backfill_projects(conn)


def _v2_to_v3(conn: Connection) -> None:
    """Typed scan events, scan diagnostics, AI options. AI tables come from create_all (R12)."""
    for column, ddl in (
        ("type", "VARCHAR"),
        ("finding_id", "INTEGER"),
        ("severity", "VARCHAR"),
        ("file", "VARCHAR"),
        ("line", "INTEGER"),
    ):
        if not _has_column(conn, "scan_events", column):
            conn.exec_driver_sql(f"ALTER TABLE scan_events ADD COLUMN {column} {ddl}")
    conn.exec_driver_sql(
        "CREATE INDEX IF NOT EXISTS ix_scan_events_scan_type_id ON scan_events (scan_id, type, id)"
    )
    if not _has_column(conn, "scans", "diagnostics_json"):
        conn.exec_driver_sql(
            "ALTER TABLE scans ADD COLUMN diagnostics_json VARCHAR DEFAULT '{}' NOT NULL"
        )
    if not _has_column(conn, "scans", "ai_options_json"):
        conn.exec_driver_sql(
            "ALTER TABLE scans ADD COLUMN ai_options_json VARCHAR "
            """DEFAULT '{"triage": false, "review": false}' NOT NULL"""
        )


def _v3_to_v4(conn: Connection) -> None:
    """Scan kinds and scan targets. The attestations table comes from create_all (R12, R51)."""
    if not _has_column(conn, "scans", "kind"):
        conn.exec_driver_sql("ALTER TABLE scans ADD COLUMN kind VARCHAR DEFAULT 'code' NOT NULL")
    if not _has_column(conn, "scans", "target_json"):
        conn.exec_driver_sql(
            "ALTER TABLE scans ADD COLUMN target_json VARCHAR DEFAULT '{}' NOT NULL"
        )
    conn.exec_driver_sql(
        "CREATE INDEX IF NOT EXISTS ix_scans_kind_created ON scans (kind, created_at)"
    )


def _backfill_projects(conn: Connection) -> None:
    rows = conn.exec_driver_sql(
        "SELECT s.id, s.created_at, u.display_name FROM scans s "
        "LEFT JOIN uploads u ON u.id = s.upload_id WHERE s.project_id IS NULL "
        "ORDER BY s.created_at, s.id"
    ).all()
    groups: dict[str, list[tuple[str, str, str | None]]] = {}
    for scan_id, created_at, display_name in rows:
        groups.setdefault(project_key(display_name), []).append((scan_id, created_at, display_name))
    if not groups:
        return
    existing: dict[str, str] = {}
    for pid, name in conn.exec_driver_sql("SELECT id, name FROM projects").all():
        # The stored name casefolded is the upload key it came from; project_key(name) is kept
        # for names that were stored before display names were stripped twice.
        existing.setdefault(name_key(name), pid)
        existing.setdefault(project_key(name), pid)
    for key, members in groups.items():
        project_id = existing.get(key)
        if project_id is None:
            project_id = new_id()
            conn.exec_driver_sql(
                "INSERT INTO projects (id, name, created_at) VALUES (?, ?, ?)",
                (project_id, project_display_name(members[-1][2]), members[0][1]),
            )
            existing[key] = project_id
        for scan_id, _created_at, _display_name in members:
            conn.exec_driver_sql(
                "UPDATE scans SET project_id = ? WHERE id = ?", (project_id, scan_id)
            )
