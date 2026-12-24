"""SQLite engine + schema bootstrap: one file, WAL, foreign keys on, PRAGMA user_version guard."""

from pathlib import Path

from sqlalchemy import URL, Engine, create_engine, event
from sqlalchemy.orm import Session, sessionmaker

from app.db.migrations import MIGRATABLE_FROM, migrate
from app.db.models import Base

SCHEMA_VERSION = 4
SCHEMA_HINT = "Delete data/vibescan.db (it is a cache) and rescan"


class SchemaMismatch(Exception):
    def __init__(self, found: int, expected: int = SCHEMA_VERSION) -> None:
        super().__init__(
            f"Database schema version {found} does not match this VibeScan build ({expected})"
        )
        self.found = found
        self.expected = expected


def make_engine(db_path: Path) -> Engine:
    # URL.create escapes spaces, '#', '?' and non-ASCII in the path; an f-string would not.
    url = URL.create(drivername="sqlite", database=str(db_path))
    engine = create_engine(url, connect_args={"timeout": 30, "check_same_thread": False})

    @event.listens_for(engine, "connect")
    def _set_pragmas(dbapi_connection, _connection_record) -> None:
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA journal_mode=WAL")
        cursor.execute("PRAGMA synchronous=NORMAL")
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

    return engine


def init_db(engine: Engine) -> None:
    with engine.begin() as conn:
        found = int(conn.exec_driver_sql("PRAGMA user_version").scalar_one())
    if found in MIGRATABLE_FROM:
        with engine.begin() as conn:
            migrate(conn, found)
    elif found not in (0, SCHEMA_VERSION):
        raise SchemaMismatch(found)
    Base.metadata.create_all(engine)
    if found == 0:
        with engine.begin() as conn:
            conn.exec_driver_sql(f"PRAGMA user_version = {SCHEMA_VERSION}")


def SessionFactory(engine: Engine) -> sessionmaker[Session]:  # name fixed by the contract
    return sessionmaker(bind=engine, expire_on_commit=False)
